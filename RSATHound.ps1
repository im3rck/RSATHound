# RSATHound.ps1
# Active Directory enumeration via ADWS (port 9389) using native RSAT cmdlets.
# Output is compatible with BofHound for BloodHound CE ingestion.
#
# Based on ShadowHound by Yehuda Smirnov (@yudasm_)
# https://github.com/Friends-Security/ShadowHound
#
# Usage: . .\RSATHound.ps1
#        RSATHound -Help


function Start-LogWindow {
    param(
        [string]$LogFilePath,
        [System.Collections.Concurrent.ConcurrentQueue[string]]$MessageQueue,
        [System.Threading.CancellationTokenSource]$Cts
    )

    $rsIss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $rs    = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($rsIss)
    $rs.ApartmentState = 'STA'
    $rs.ThreadOptions   = 'ReuseThread'
    $rs.Open()

    $ps = [System.Management.Automation.PowerShell]::Create()
    $ps.Runspace = $rs

    [void]$ps.AddScript({
        param($LogFilePath, $MessageQueue, $Cts)

        Add-Type -AssemblyName PresentationFramework
        Add-Type -AssemblyName PresentationCore
        Add-Type -AssemblyName WindowsBase

        $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="RSATHound" Height="520" Width="780"
        Background="#1E1E1E" FontFamily="Consolas" FontSize="12"
        WindowStartupLocation="CenterScreen" Topmost="False">
    <Grid Margin="10">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
        </Grid.RowDefinitions>

        <!-- Stats bar -->
        <Border Grid.Row="0" Background="#2D2D2D" CornerRadius="4" Padding="10,6" Margin="0,0,0,6">
            <Grid>
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>
                <StackPanel Grid.Column="0" Orientation="Horizontal">
                    <TextBlock Text="Objects: " Foreground="#888" />
                    <TextBlock x:Name="TxtCount" Text="0" Foreground="#4EC9B0" FontWeight="Bold"/>
                </StackPanel>
                <StackPanel Grid.Column="1" Orientation="Horizontal">
                    <TextBlock Text="Elapsed: " Foreground="#888"/>
                    <TextBlock x:Name="TxtElapsed" Text="00:00:00" Foreground="#CE9178"/>
                </StackPanel>
                <StackPanel Grid.Column="2" Orientation="Horizontal">
                    <TextBlock Text="Status: " Foreground="#888"/>
                    <TextBlock x:Name="TxtStatus" Text="Running" Foreground="#4EC9B0"/>
                </StackPanel>
            </Grid>
        </Border>

        <!-- Current container -->
        <Border Grid.Row="1" Background="#2D2D2D" CornerRadius="4" Padding="10,6" Margin="0,0,0,6">
            <StackPanel Orientation="Horizontal">
                <TextBlock Text="Container: " Foreground="#888"/>
                <TextBlock x:Name="TxtContainer" Text="" Foreground="#9CDCFE" TextTrimming="CharacterEllipsis"/>
            </StackPanel>
        </Border>

        <!-- Log file path -->
        <Border Grid.Row="2" Background="#2D2D2D" CornerRadius="4" Padding="10,4" Margin="0,0,0,6">
            <StackPanel Orientation="Horizontal">
                <TextBlock Text="Log: " Foreground="#888"/>
                <TextBlock x:Name="TxtLogPath" Text="" Foreground="#666" FontSize="10"/>
            </StackPanel>
        </Border>

        <!-- Log output -->
        <Border Grid.Row="3" Background="#111111" CornerRadius="4" Padding="4">
            <ScrollViewer x:Name="Scroller" VerticalScrollBarVisibility="Auto">
                <TextBlock x:Name="TxtLog" Foreground="#D4D4D4" TextWrapping="Wrap"
                           Padding="6" VerticalAlignment="Top"/>
            </ScrollViewer>
        </Border>
    </Grid>
</Window>
'@
        $reader = [System.Xml.XmlNodeReader]::new([xml]$xaml)
        $window = [System.Windows.Markup.XamlReader]::Load($reader)

        $txtCount     = $window.FindName('TxtCount')
        $txtElapsed   = $window.FindName('TxtElapsed')
        $txtStatus    = $window.FindName('TxtStatus')
        $txtContainer = $window.FindName('TxtContainer')
        $txtLog       = $window.FindName('TxtLog')
        $scroller     = $window.FindName('Scroller')
        $txtLogPath   = $window.FindName('TxtLogPath')

        $txtLogPath.Text = $LogFilePath

        $logWriter = [System.IO.StreamWriter]::new($LogFilePath, $false, [System.Text.Encoding]::UTF8)
        $logWriter.AutoFlush = $true

        # Mark the run log hidden so it doesn't clutter the output directory
        try { [System.IO.File]::SetAttributes($LogFilePath, [System.IO.FileAttributes]::Hidden) } catch {}

        $startTime  = [datetime]::Now
        $objectCount = 0
        $logLines    = [System.Text.StringBuilder]::new()

        $timer = [System.Windows.Threading.DispatcherTimer]::new()
        $timer.Interval = [TimeSpan]::FromMilliseconds(400)

        $timer.Add_Tick({
            # Drain queue
            $msg = $null
            $batch = [System.Text.StringBuilder]::new()
            while ($MessageQueue.TryDequeue([ref]$msg)) {
                $ts = '[{0:HH:mm:ss}] ' -f [datetime]::Now

                # Parse object count updates
                if ($msg -match '^\[COUNT\](\d+)$') {
                    $objectCount = [int]$Matches[1]
                    $txtCount.Text = $objectCount.ToString('N0')
                    $logWriter.WriteLine("$ts[COUNT] $objectCount")
                    continue
                }

                # Parse container updates
                if ($msg -match '^\[CONTAINER\](.+)$') {
                    $txtContainer.Text = $Matches[1]
                    $logWriter.WriteLine("$ts[CONTAINER] $($Matches[1])")
                    continue
                }

                # Parse status
                if ($msg -match '^\[STATUS\](.+)$') {
                    $s = $Matches[1]
                    $txtStatus.Text = $s
                    $txtStatus.Foreground = if ($s -eq 'Complete') {
                        [System.Windows.Media.Brushes]::LightGreen
                    } elseif ($s -match 'Error|Failed') {
                        [System.Windows.Media.Brushes]::Tomato
                    } else {
                        [System.Windows.Media.SolidColorBrush]::new([System.Windows.Media.Color]::FromRgb(0x4E,0xC9,0xB0))
                    }
                    $logWriter.WriteLine("$ts[STATUS] $s")
                    continue
                }

                # Regular log line
                [void]$batch.AppendLine("$ts$msg")
                $logWriter.WriteLine("$ts$msg")
            }

            if ($batch.Length -gt 0) {
                [void]$logLines.Append($batch.ToString())
                $txtLog.Text = $logLines.ToString()
                $scroller.ScrollToEnd()
            }

            # Update elapsed
            $elapsed = [datetime]::Now - $startTime
            $txtElapsed.Text = $elapsed.ToString('hh\:mm\:ss')

            # Check if done
            if ($Cts.IsCancellationRequested) {
                $timer.Stop()
                $logWriter.Close()
            }
        })

        $timer.Start()
        $window.ShowDialog() | Out-Null
        $timer.Stop()
        try { $logWriter.Close() } catch {}
    }).AddArgument($LogFilePath).AddArgument($MessageQueue).AddArgument($Cts)

    $handle = $ps.BeginInvoke()
    return @{ PS = $ps; Handle = $handle; RS = $rs }
}

function Write-Log {
    param(
        [System.Collections.Concurrent.ConcurrentQueue[string]]$Queue,
        [string]$Message,
        [switch]$NoConsole
    )
    if ($null -ne $Queue) { $Queue.Enqueue($Message) }
    if (-not $NoConsole)  { Write-Output $Message }
}

function RSATHound {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false, HelpMessage = 'The domain controller to query.')]
        [string]$Server,

        [Parameter(Mandatory = $false, HelpMessage = 'Path to the output file where results will be saved.')]
        [ValidateNotNullOrEmpty()]
        [string]$OutputFilePath,

        [Parameter(Mandatory = $false, HelpMessage = 'LDAP filter to customize the search.')]
        [string]$LdapFilter = '(ObjectGuid=*)',

        [Parameter(Mandatory = $false, HelpMessage = 'The base DN for the search.')]
        [string]$SearchBase,

        [Parameter(Mandatory = $false, HelpMessage = 'The number of objects to include in one page for paging LDAP searches.')]
        [int]$PageSize = 1000,

        [Parameter(Mandatory = $false, HelpMessage = 'Per-query timeout in seconds before retrying.')]
        [int]$QueryTimeoutSeconds = 300,

        [Parameter(Mandatory = $false, HelpMessage = 'PSCredential object for alternate credentials.')]
        [pscredential]$Credential,

        [Parameter(Mandatory = $false, HelpMessage = 'Splits the search across top-level containers to handle large domains.')]
        [switch]$SplitSearch,

        [Parameter(Mandatory = $false, HelpMessage = 'Skip range queries and go straight to per-letter. Use when range queries consistently time out.')]
        [switch]$SkipRanges,

        [Parameter(Mandatory = $false, HelpMessage = 'Path to a file containing a list of parsed containers.')]
        [string]$ParsedContainers,

        [Parameter(Mandatory = $false, HelpMessage = 'Recursively process containers that fail.')]
        [switch]$Recurse,

        [Parameter(Mandatory = $false, HelpMessage = 'Enumerate certificates.')]
        [switch]$Certificates,

        [Parameter(Mandatory = $false, HelpMessage = 'Preset query mode. Options: Kerberoast, ASREPRoast, UnconstrainedDelegation, ConstrainedDelegation, RBCD, AdminCount, DomainAdmins, EnterpriseAdmins, ADCS, BadSuccessor, SCCM, GPOs, PasswordIssues, NeverLogon, LAPS, gMSA, Trusts, DCSync. Sets LdapFilter and SearchBase automatically.')]
        [string]$Preset,

        [Parameter(Mandatory = $false, HelpMessage = 'Scan ACLs for dangerous rights on specified object class. Options: Privileged, Users, Computers, Groups, OUs, GPOs, Domain, All. Outputs CSV alongside OutputFilePath.')]
        [string]$ScanACLs,

        [Parameter(Mandatory = $false, HelpMessage = 'Filter ScanACLs output to only show ACEs where this identity appears. Accepts sAMAccountName, SID, or partial name.')]
        [string]$ScanACLsIdentity,

        [Parameter(Mandatory = $false, HelpMessage = 'Scan ACLs on a specific target object. Accepts sAMAccountName or DN. Returns who has dangerous rights OVER this object. Fast - single Get-Acl call.')]
        [string]$ScanACLsTarget,

        [Parameter(Mandatory = $false, HelpMessage = 'Restrict query to objects whose name starts with this character. ANDed into the existing LdapFilter. Forces a single direct query.')]
        [string]$Letter,

        [Parameter(Mandatory = $false, HelpMessage = 'Maximum parallel runspaces for SplitSearch mode. Default: 4.')]
        [int]$MaxParallel = 4,

        [Parameter(Mandatory = $false, HelpMessage = 'Display help information.')]
        [switch]$Help
    )

    if ($Help) { Print-Help; return }
    $script:PresetSkipSplit = $false  # Reset each invocation

    # ── Preset mode: resolve LdapFilter and SearchBase from preset name ──────
    if ($Preset) {
        $presetDomain = if ($SearchBase) { $SearchBase } else {
            $p = @{}; if ($Server) { $p['Server'] = $Server }; if ($Credential) { $p['Credential'] = $Credential }
            try { (Get-ADRootDSE @p).defaultNamingContext } catch { $null }
        }
        $presetConfig = @{
            'Kerberoast'            = @{ Filter = "(&(objectClass=user)(servicePrincipalName=*)(!(objectClass=computer))(!(sAMAccountName=krbtgt))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"; Base = $presetDomain; Split = $false }
            'ASREPRoast'            = @{ Filter = "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))"; Base = $presetDomain; Split = $false }
            'UnconstrainedDelegation' = @{ Filter = "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))"; Base = $presetDomain; Split = $false }
            'ConstrainedDelegation'  = @{ Filter = "(&(msDS-AllowedToDelegateTo=*)(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))"; Base = $presetDomain; Split = $false }
            'RBCD'                   = @{ Filter = "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)"; Base = $presetDomain; Split = $false }
            'AdminCount'             = @{ Filter = "(&(objectClass=user)(adminCount=1))"; Base = $presetDomain; Split = $false }
            'DomainAdmins'           = @{ Filter = "(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins,CN=Users,$presetDomain))"; Base = $presetDomain; Split = $false }
            'EnterpriseAdmins'       = @{ Filter = "(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=CN=Enterprise Admins,CN=Users,$presetDomain))"; Base = $presetDomain; Split = $false }
            'ProtectedUsers'         = @{ Filter = "(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=CN=Protected Users,CN=Users,$presetDomain))"; Base = $presetDomain; Split = $false }
            'SchemaAdmins'           = @{ Filter = "(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=CN=Schema Admins,CN=Users,$presetDomain))"; Base = $presetDomain; Split = $false }
            'ADCS'                   = @{ Filter = "(|(objectClass=pKIEnrollmentService)(objectClass=pKICertificateTemplate)(objectClass=certificationAuthority)(objectClass=msPKI-Enterprise-Oid))"; Base = "CN=Configuration,$presetDomain"; Split = $false }
            'BadSuccessor'           = @{ Filter = "(objectClass=msDS-DelegatedManagedServiceAccount)"; Base = $presetDomain; Split = $false }
            'BadSuccessorKDS'        = @{ Filter = "(objectClass=msKds-ProvRootKey)"; Base = "CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,$presetDomain"; Split = $false }
            'SCCM'                   = @{ Filter = "(|(objectClass=mSSMSSite)(objectClass=mSSMSManagementPoint))"; Base = "CN=System Management,CN=System,$presetDomain"; Split = $false }
            'GPOs'                   = @{ Filter = "(objectClass=groupPolicyContainer)"; Base = $presetDomain; Split = $false }
            'PasswordIssues'         = @{ Filter = "(&(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|(userAccountControl:1.2.840.113556.1.4.803:=65536)(userAccountControl:1.2.840.113556.1.4.803:=32)(userAccountControl:1.2.840.113556.1.4.803:=128)))"; Base = $presetDomain; Split = $false }
            'NeverLogon'             = @{ Filter = "(&(objectClass=user)(!(lastLogonTimestamp=*))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"; Base = $presetDomain; Split = $false }
            'Computers'              = @{ Filter = "(objectClass=computer)"; Base = $presetDomain; Split = $true }
            'LAPS'                   = @{ Filter = "(|(ms-Mcs-AdmPwd=*)(msLAPS-Password=*)(msLAPS-EncryptedPassword=*))"; Base = $presetDomain; Split = $false }
            'LAPSv2'                 = @{ Filter = "(msLAPS-EncryptedPassword=*)"; Base = $presetDomain; Split = $false }
            'gMSA'                   = @{ Filter = "(objectClass=msDS-GroupManagedServiceAccount)"; Base = $presetDomain; Split = $false }
            'Trusts'                 = @{ Filter = "(objectClass=trustedDomain)"; Base = $presetDomain; Split = $false }
            'ShadowCredentials'      = @{ Filter = "(msDS-KeyCredentialLink=*)"; Base = $presetDomain; Split = $false }
            'MSSQL'                  = @{ Filter = "(&(objectClass=user)(servicePrincipalName=MSSQLSvc/*)(!(objectClass=computer)))"; Base = $presetDomain; Split = $false }
            'Sites'                  = @{ Filter = "(objectClass=site)"; Base = "CN=Sites,CN=Configuration,$presetDomain"; Split = $false }
            'Subnets'                = @{ Filter = "(objectClass=subnet)"; Base = "CN=Subnets,CN=Sites,CN=Configuration,$presetDomain"; Split = $false }
            'FineGrainedPSO'         = @{ Filter = "(objectClass=msDS-PasswordSettings)"; Base = "CN=Password Settings Container,CN=System,$presetDomain"; Split = $false }
            'MachineAccountQuota'    = @{ Filter = "(objectClass=domain)"; Base = $presetDomain; Split = $false }
            'DnsAdmins'              = @{ Filter = "(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=CN=DnsAdmins,CN=Users,$presetDomain))"; Base = $presetDomain; Split = $false }
            'StaleComputers'         = @{ Filter = '(computed-at-runtime)'; Base = $presetDomain; Split = $false }
            'SIDHistory'             = @{ Filter = "(sIDHistory=*)"; Base = $presetDomain; Split = $false }
            'Exchange'               = @{ Filter = "(|(objectClass=msExchExchangeServer)(objectClass=msExchClientAccessServer)(objectClass=msExchTransportService))"; Base = "CN=Configuration,$presetDomain"; Split = $false }
            'DisabledAccounts'       = @{ Filter = "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2))"; Base = $presetDomain; Split = $false }
            'ServiceAccounts'        = @{ Filter = "(&(objectClass=user)(servicePrincipalName=*)(!(objectClass=computer)))"; Base = $presetDomain; Split = $false }
            'PreWindows2000'         = @{ Filter = "(&(objectClass=group)(cn=Pre-Windows 2000 Compatible Access))"; Base = $presetDomain; Split = $false }
        }
        if (-not $presetConfig.ContainsKey($Preset)) {
            Write-Host "[!] Unknown preset '$Preset'. Valid presets: $($presetConfig.Keys -join ', ')" -ForegroundColor Red
            return
        }
        # Resolve Configuration NC for presets that need it
        $configNC = $null
        if ($Preset -in @('ADCS','BadSuccessorKDS','Sites','Subnets','Exchange')) {
            try {
                $p2 = @{}
                if ($Server)     { $p2['Server']     = $Server }
                if ($Credential) { $p2['Credential'] = $Credential }
                $configNC = (Get-ADRootDSE @p2 -ErrorAction Stop).configurationNamingContext
                Write-Output "[*] Resolved configurationNamingContext: $configNC"
            } catch {
                Write-Output "[!] Could not resolve configurationNamingContext: $_"
            }
        }

        $cfg = $presetConfig[$Preset]

        # Override base with properly resolved Configuration NC
        if ($configNC -and $cfg.Base -match '^CN=Configuration,') {
            $cfg = $cfg.Clone()
            $cfg.Base = $configNC
        }

        # StaleComputers: compute 90-day-ago timestamp at runtime
        if ($Preset -eq 'StaleComputers') {
            $staleTs = (Get-Date).AddDays(-90).ToFileTime()
            $cfg = $cfg.Clone()
            # Include computers with no lastLogonTimestamp (never logged on) via OR
            $cfg.Filter = "(&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|(!(lastLogonTimestamp=*))(lastLogonTimestamp<=$staleTs)))"
        }
        if (-not $LdapFilter -or $LdapFilter -eq '(ObjectGuid=*)') { $LdapFilter = $cfg.Filter }
        if (-not $SearchBase -and $cfg.Base) { $SearchBase = $cfg.Base }
        if ($cfg.Split -eq $false -and -not $SplitSearch -and -not $SkipRanges) { $script:PresetSkipSplit = $true }
        Write-Output "[*] Preset '$Preset' -> LdapFilter: $LdapFilter"
        if ($SearchBase) { Write-Output "[*] Preset '$Preset' -> SearchBase: $SearchBase" }
    }

    if ($Certificates -and ($SplitSearch -or $Recurse -or $ParsedContainers -or $SearchBase)) {
        Write-Host '[!] Certificate enumeration is done separately from the rest of the enumeration.' -ForegroundColor Red
        return
    }

    if (-not $OutputFilePath) { Write-Host '[!] -OutputFilePath is required.' -ForegroundColor Red; return }
    if ($ParsedContainers -and -not $SplitSearch) { Write-Host '[!] Cannot parse containers if -SplitSearch is not provided.' -ForegroundColor Red; return }
    if ($Recurse -and -not $SplitSearch) { Write-Host '[!] Cannot recurse if -SplitSearch is not provided.' -ForegroundColor Red; return }
    if ($ParsedContainers -and -not (Test-Path -Path $ParsedContainers)) { Write-Host '[!] -ParsedContainers path not found, provide a valid path.' -ForegroundColor Red; return }

    # Validate ScanACLs class before opening WPF window
    $validScanACLsClasses = @('Privileged','Users','Computers','Groups','OUs','GPOs','Domain','All')
    if ($ScanACLs -and $ScanACLs -notin $validScanACLsClasses) {
        Write-Host "[!] Unknown -ScanACLs value '$ScanACLs'. Valid: $($validScanACLsClasses -join ', ')" -ForegroundColor Red
        return
    }

    # Validate and apply -Letter filter
    if ($Letter) {
        if ($SplitSearch) {
            Write-Host '[!] -Letter cannot be combined with -SplitSearch.' -ForegroundColor Red
            return
        }
        if ($Letter.Length -ne 1) {
            Write-Host '[!] -Letter must be a single character.' -ForegroundColor Red
            return
        }
        $ldapChar = switch ($Letter) {
            '!' { '\21' } '$' { '\24' } '(' { '\28' } ')' { '\29' }
            '*' { '\2a' } '\' { '\5c' } '{' { '\7b' } '}' { '\7d' }
            default { $Letter }
        }
        $LdapFilter = "(&$LdapFilter(name=$ldapChar*))"
        $script:PresetSkipSplit = $true
        Write-Output "[*] Letter filter applied -> LdapFilter: $LdapFilter"
    }

    # Pre-check: verify ADWS connectivity before opening WPF window
    if ($Server) {
        try {
            $preCheckParams = @{ Server = $Server; ErrorAction = 'Stop' }
            if ($Credential) { $preCheckParams['Credential'] = $Credential }
            $null = Get-ADRootDSE @preCheckParams
        } catch {
            Write-Host "[!] Cannot connect to ADWS on ${Server}: $_" -ForegroundColor Red
            return
        }
    }

    $checkpointFile = "$OutputFilePath.checkpoint"
    $logFile        = [System.IO.Path]::ChangeExtension($OutputFilePath, '.run.log')
    $isResume       = Test-Path $checkpointFile

    # Create output directory if it doesn't exist
    $outputDir = Split-Path -Parent $OutputFilePath
    if ($outputDir -and -not (Test-Path $outputDir)) {
        New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
    }

    # Start WPF log window in STA runspace
    $logQueue = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
    $logCts   = [System.Threading.CancellationTokenSource]::new()
    $null = Start-LogWindow -LogFilePath $logFile -MessageQueue $logQueue -Cts $logCts

    Print-Logo
    Write-Output '[+] Executing with the following parameters:'
    if ($Server)            { Write-Output "   - Server: $Server" }
    Write-Output "   - OutputFilePath: $OutputFilePath"
    if ($LdapFilter -and -not $ScanACLs) { Write-Output "   - LdapFilter: $LdapFilter" }
    if ($SearchBase)        { Write-Output "   - SearchBase: $SearchBase" }
    if ($SplitSearch)       { Write-Output '   - SplitSearch enabled' }
    if ($SkipRanges)        { Write-Output '   - SkipRanges enabled (going straight to per-letter)' }
    if ($Preset)            { Write-Output "   - Preset: $Preset" }
    if ($ScanACLs)          { Write-Output "   - ScanACLs: $ScanACLs" }
    if ($ScanACLsIdentity)  { Write-Output "   - ScanACLsIdentity filter: $ScanACLsIdentity" }
    if ($ScanACLsTarget)    { Write-Output "   - ScanACLsTarget: $ScanACLsTarget" }
    if ($Recurse)           { Write-Output '   - Recurse enabled' }
    if ($Credential)        { Write-Output "   - Credential: $($Credential.UserName)" }
    if ($ParsedContainers)  { Write-Output "   - ParsedContainers: $ParsedContainers" }
    if ($Letter)            { Write-Output "   - Letter: $Letter" }
    if ($SplitSearch)       { Write-Output "   - MaxParallel: $MaxParallel" }
    Write-Output "   - PageSize: $PageSize"
    Write-Output "   - QueryTimeoutSeconds: $QueryTimeoutSeconds"
    Write-Output "   - Checkpoint file: $checkpointFile"
    if ($isResume) { Write-Output '[*] Resuming from previous checkpoint.' } else { Write-Output '[*] Fresh run.' }

    # Load checkpoint
    $checkpointedContainers = @()
    if ($isResume) {
        $checkpointedContainers = [System.IO.File]::ReadAllLines($checkpointFile)
        Write-Output "[*] Loaded $($checkpointedContainers.Count) checkpoint entries."
    }
    if ($ParsedContainers -and (Test-Path $ParsedContainers)) {
        $checkpointedContainers += Get-Content $ParsedContainers
        $checkpointedContainers = $checkpointedContainers | Select-Object -Unique
    }

    $count = [ref]0
    $printingThreshold = 1000
    $summaryLine = ''

    $getAdObjectParams = @{
        Properties     = '*'
        LdapFilter     = $LdapFilter
        ResultPageSize = $PageSize
    }
    if ($Server)     { $getAdObjectParams['Server']     = $Server }
    if ($SearchBase) { $getAdObjectParams['SearchBase'] = $SearchBase }
    if ($Credential) { $getAdObjectParams['Credential'] = $Credential }

    # Open file: append if resuming, overwrite if fresh
    # ScanACLs writes to .acls.csv only — skip creating main output file
    $fileMode = if ($isResume) { [System.IO.FileMode]::Append } else { [System.IO.FileMode]::Create }
    if (-not $ScanACLs) {
        $fs = New-Object System.IO.FileStream($OutputFilePath, $fileMode, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
        $streamWriter = New-Object System.IO.StreamWriter($fs, [System.Text.Encoding]::UTF8)
    } else {
        $fs = $null
        $streamWriter = $null
    }

    # Mutex for checkpoint file locking across runspaces
    $checkpointMutex = New-Object System.Threading.Mutex($false, 'RSATHoundCheckpoint')

    $unprocessedContainers = [System.Collections.Generic.List[string]]::new()
    $pool = $null

    try {
        # ── ScanACLsTarget mode: single object, direct Get-Acl, no enumeration ──
        if ($ScanACLsTarget) {
            $aclCsvPath = "$OutputFilePath.acls.csv"
            $dangerousRights = "GenericAll|GenericWrite|WriteDACL|WriteOwner|WriteProperty|AllExtendedRights|Self"
            $skipIdentities  = "NT AUTHORITY\\SYSTEM|NT AUTHORITY\\ENTERPRISE DOMAIN CONTROLLERS|" +
                               "BUILTIN\\Administrators|\\bDomain Admins\\b|\\bEnterprise Admins\\b|CREATOR OWNER|" +
                               "\\bKey Admins\\b|\\bEnterprise Key Admins\\b|\\bAccount Operators\\b|\\bBackup Operators\\b"

            # Ensure AD: PSDrive exists
            if (-not (Get-PSDrive -Name AD -ErrorAction SilentlyContinue)) {
                try {
                    Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue | Out-Null
                    $adDriveParams = @{ Name = 'AD'; PSProvider = 'ActiveDirectory'; Root = '//RootDSE/' }
                    if ($Server)     { $adDriveParams['Server']     = $Server }
                    if ($Credential) { $adDriveParams['Credential'] = $Credential }
                    New-PSDrive @adDriveParams -ErrorAction Stop | Out-Null
                } catch {
                    Write-Log -Queue $logQueue -Message "[!] Could not initialise AD: PSDrive: $_"
                }
            }

            # Resolve sAMAccountName to DN if not already a DN
            $targetDN = $ScanACLsTarget
            if ($ScanACLsTarget -notmatch '^(CN|OU|DC)=') {
                Write-Log -Queue $logQueue -Message "[*] Resolving '$ScanACLsTarget' to DN..."
                try {
                    $resolveParams = @{ Filter = "sAMAccountName -eq '$ScanACLsTarget'"; Properties = 'DistinguishedName' }
                    if ($Server)     { $resolveParams['Server']     = $Server }
                    if ($Credential) { $resolveParams['Credential'] = $Credential }
                    $resolved = Get-ADObject @resolveParams -ErrorAction Stop | Select-Object -First 1
                    if ($resolved) {
                        $targetDN = $resolved.DistinguishedName
                        Write-Log -Queue $logQueue -Message "[*] Resolved to: $targetDN"
                    } else {
                        Write-Log -Queue $logQueue -Message "[!] Could not resolve '$ScanACLsTarget' - try passing the full DN instead"
                        $logCts.Cancel()
                        return
                    }
                } catch {
                    Write-Log -Queue $logQueue -Message "[!] Resolution failed: $_"
                    $logCts.Cancel()
                    return
                }
            }

            Write-Log -Queue $logQueue -Message "[*] Scanning ACLs on: $targetDN"
            $logQueue.Enqueue("[CONTAINER]Target: $targetDN")

            $results = [System.Collections.Generic.List[PSCustomObject]]::new()
            try {
                $acl = Get-Acl -Path "AD:$targetDN" -ErrorAction Stop
                foreach ($ace in $acl.Access) {
                    if ($ace.AccessControlType -ne 'Allow') { continue }
                    if ($ace.IsInherited) { continue }
                    if ($ace.ActiveDirectoryRights -notmatch $dangerousRights) { continue }
                    $identity = $ace.IdentityReference.ToString()
                    if ($identity -match $skipIdentities) { continue }
                    $results.Add([PSCustomObject]@{
                        'Object DN'         = $targetDN
                        'Identity'          = $identity
                        'Granted Rights'    = $ace.ActiveDirectoryRights.ToString()
                        'Applies To (GUID)' = if ($ace.ObjectType -ne [guid]::Empty) { $ace.ObjectType.ToString() } else { 'All Properties' }
                    })
                }
                Write-Log -Queue $logQueue -Message "[+] Found $($results.Count) interesting ACE(s) on $targetDN"
            } catch {
                Write-Log -Queue $logQueue -Message "[!] Failed to read ACL for ${targetDN}: $_"
            }

            try {
                $results | Export-Csv -Path $aclCsvPath -NoTypeInformation -Encoding UTF8
                Write-Log -Queue $logQueue -Message "[+] Output -> $aclCsvPath"
            } catch {
                Write-Log -Queue $logQueue -Message "[!] Failed to write CSV: $_"
            }
            $logQueue.Enqueue("[COUNT]$($results.Count)")
            $logQueue.Enqueue("[STATUS]Complete")
            Start-Sleep -Milliseconds 800
            $logCts.Cancel()
            return
        }

        # ── ScanACLs mode ─────────────────────────────────────────────────────
        if ($ScanACLs) {
            $aclCsvPath = "$OutputFilePath.acls.csv"
            $dangerousRights = "GenericAll|GenericWrite|WriteDACL|WriteOwner|WriteProperty|AllExtendedRights|Self"
            $skipIdentities  = "NT AUTHORITY\\SYSTEM|NT AUTHORITY\\ENTERPRISE DOMAIN CONTROLLERS|" +
                               "BUILTIN\\Administrators|\\bDomain Admins\\b|\\bEnterprise Admins\\b|CREATOR OWNER|" +
                               "\\bKey Admins\\b|\\bEnterprise Key Admins\\b|\\bAccount Operators\\b|\\bBackup Operators\\b"

            $resolvedBase = if ($SearchBase) { $SearchBase } else {
                $p = @{}; if ($Server) { $p['Server'] = $Server }; if ($Credential) { $p['Credential'] = $Credential }
                try { (Get-ADRootDSE @p).defaultNamingContext } catch { $null }
            }

            $classMap = @{
                'Users'      = "(&(objectClass=user)(!(objectClass=computer)))"
                'Computers'  = "(objectClass=computer)"
                'Groups'     = "(objectClass=group)"
                'OUs'        = "(objectClass=organizationalUnit)"
                'GPOs'       = "(objectClass=groupPolicyContainer)"
                'Domain'     = "(objectClass=domain)"
                'All'        = "(|(objectClass=user)(objectClass=computer)(objectClass=group)(objectClass=organizationalUnit)(objectClass=groupPolicyContainer)(objectClass=domain))"
                'Privileged' = "PRIVILEGED_SPECIAL"
            }

            if (-not $classMap.ContainsKey($ScanACLs)) {
                Write-Error "[!] Unknown -ScanACLs value '$ScanACLs'. Valid: Privileged, Domain, Groups, OUs, GPOs, Users, Computers, All"
                return
            }

            Write-Log -Queue $logQueue -Message "[*] ScanACLs mode: scanning $ScanACLs objects for dangerous ACEs..."
            $logQueue.Enqueue("[CONTAINER]ACL Scan: $ScanACLs")

            # Ensure AD: PSDrive exists for Get-Acl "AD:..." calls
            # The drive is created by the AD module but only when a session is initialised
            if (-not (Get-PSDrive -Name AD -ErrorAction SilentlyContinue)) {
                try {
                    Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue | Out-Null
                    $adDriveParams = @{ Name = 'AD'; PSProvider = 'ActiveDirectory'; Root = '//RootDSE/' }
                    if ($Server)     { $adDriveParams['Server']     = $Server }
                    if ($Credential) { $adDriveParams['Credential'] = $Credential }
                    New-PSDrive @adDriveParams -ErrorAction Stop | Out-Null
                    Write-Log -Queue $logQueue -Message "[*] AD: PSDrive initialised"
                } catch {
                    Write-Log -Queue $logQueue -Message "[!] Could not initialise AD: PSDrive: $_. Get-Acl calls will fail."
                }
            }

            $baseAdParams = @{ Properties = 'DistinguishedName'; SearchBase = $resolvedBase; SearchScope = 'Subtree'; ResultPageSize = $PageSize }
            if ($Server)     { $baseAdParams['Server']     = $Server }
            if ($Credential) { $baseAdParams['Credential'] = $Credential }

            $results = [System.Collections.Generic.List[PSCustomObject]]::new()
            $scanned = 0
            $objects = [System.Collections.Generic.List[object]]::new()

            if ($ScanACLs -eq 'Privileged') {
                # Surgical scan: domain object + adminCount=1 groups + GPOs + top-level OUs only
                Write-Log -Queue $logQueue -Message "[*] Privileged scan: Domain + AdminCount groups + GPOs + top-level OUs"
                $targets = [System.Collections.Generic.List[string]]::new()

                # Domain object
                try {
                    $p = $baseAdParams.Clone(); $p['LdapFilter'] = '(objectClass=domain)'
                    Get-ADObject @p | ForEach-Object { $targets.Add($_.DistinguishedName) }
                } catch {}

                # AdminCount=1 groups
                try {
                    $p = $baseAdParams.Clone(); $p['LdapFilter'] = '(&(objectClass=group)(adminCount=1))'
                    Get-ADObject @p | ForEach-Object { $targets.Add($_.DistinguishedName) }
                } catch {}

                # All GPOs
                try {
                    $p = $baseAdParams.Clone(); $p['LdapFilter'] = '(objectClass=groupPolicyContainer)'
                    Get-ADObject @p | ForEach-Object { $targets.Add($_.DistinguishedName) }
                } catch {}

                # Top-level OUs only (OneLevel scope)
                try {
                    $p = $baseAdParams.Clone(); $p['LdapFilter'] = '(objectClass=organizationalUnit)'; $p['SearchScope'] = 'OneLevel'
                    Get-ADObject @p | ForEach-Object { $targets.Add($_.DistinguishedName) }
                } catch {}

                $targets | ForEach-Object { $objects.Add([PSCustomObject]@{ DistinguishedName = $_ }) }
                Write-Log -Queue $logQueue -Message "[*] Privileged scan targets: $($objects.Count) objects (Domain + AdminCount groups + GPOs + top-level OUs)"
            } else {
                $p = $baseAdParams.Clone()
                $p['LdapFilter'] = $classMap[$ScanACLs]
                try {
                    @(Get-ADObject @p -ErrorAction Stop) | ForEach-Object { $objects.Add($_) }
                } catch {
                    Write-Log -Queue $logQueue -Message "[!] Failed to enumerate objects for ACL scan: $_"
                    $logCts.Cancel()
                    return
                }
            }

            $totalObjects = $objects.Count
            Write-Log -Queue $logQueue -Message "[*] Found $totalObjects objects to scan"

            foreach ($obj in $objects) {
                $dn = $obj.DistinguishedName
                $scanned++
                $logQueue.Enqueue("[CONTAINER]Scanning ${scanned}/${totalObjects}: $dn")
                try {
                    $acl = Get-Acl -Path "AD:$dn" -ErrorAction Stop
                    $aclHits = 0
                    foreach ($ace in $acl.Access) {
                        if ($ace.AccessControlType -ne 'Allow') { continue }
                        if ($ace.IsInherited) { continue }
                        if ($ace.ActiveDirectoryRights -notmatch $dangerousRights) { continue }
                        $identity = $ace.IdentityReference.ToString()
                        if ($identity -match $skipIdentities) { continue }
                        $results.Add([PSCustomObject]@{
                            'Object DN'          = $dn
                            'Identity'           = $identity
                            'Granted Rights'     = $ace.ActiveDirectoryRights.ToString()
                            'Applies To (GUID)'  = if ($ace.ObjectType -ne [guid]::Empty) { $ace.ObjectType.ToString() } else { 'All Properties' }
                        })
                        $aclHits++
                    }
                    if ($aclHits -gt 0) {
                        Write-Log -Queue $logQueue -Message "[!] $aclHits interesting ACE(s) on: $dn"
                    } else {
                        Write-Log -Queue $logQueue -Message "[*] Clean: $dn"
                    }
                    $logQueue.Enqueue("[COUNT]$($results.Count)")
                } catch {
                    Write-Log -Queue $logQueue -Message "[!] Could not read ACL for ${dn}: $_"
                }
            }

            try {
                $csvOutput = if ($ScanACLsIdentity) {
                    $filtered = $results | Where-Object { $_.'Identity' -match [regex]::Escape($ScanACLsIdentity) }
                    Write-Log -Queue $logQueue -Message "[*] Filtered to identity '$ScanACLsIdentity': $($filtered.Count) matching ACEs"
                    $filtered
                } else { $results }
                $csvOutput | Export-Csv -Path $aclCsvPath -NoTypeInformation -Encoding UTF8
                Write-Log -Queue $logQueue -Message "[+] ACL scan complete: $($results.Count) ACEs found ($scanned objects scanned) -> $aclCsvPath"
            } catch {
                Write-Log -Queue $logQueue -Message "[!] Failed to write CSV: $_"
            }
            $logQueue.Enqueue("[STATUS]Complete")
            Start-Sleep -Milliseconds 800
            $logCts.Cancel()
            return
        }

        if ($Certificates) {
            Write-Output '[*] Getting Configuration Naming Context...'
            $configEnumParams = @{}
            if ($Server)     { $configEnumParams['Server']     = $Server }
            if ($Credential) { $configEnumParams['Credential'] = $Credential }
            $configContext = (Get-ADRootDSE @configEnumParams).ConfigurationNamingContext
            if ($null -eq $configContext) { Write-Error '[-] Failed to retrieve ConfigurationNamingContext.'; return }

            Write-Output "[*] Enumerating PKI objects under $configContext..."
            $getAdObjectParams['SearchBase'] = $configContext

            foreach ($filter in @('(objectClass=pKIEnrollmentService)', '(objectClass=pKICertificateTemplate)', '(objectClass=certificationAuthority)', '(objectclass=msPKI-Enterprise-Oid)')) {
                $getAdObjectParams['LdapFilter'] = $filter
                $logQueue.Enqueue("[CONTAINER]PKI: $filter")
                Perform-ADQuery -SearchParams $getAdObjectParams -StreamWriter $streamWriter -Count $count -PrintingThreshold $printingThreshold -TimeoutSeconds $QueryTimeoutSeconds -LogQueue $logQueue
            }

        } elseif (-not $SplitSearch) {
            # ── Flat query mode ──────────────────────────────────────────

            # When preset or SkipRanges: single direct query, no splitting
            if ($SkipRanges -or $script:PresetSkipSplit) {
                $logQueue.Enqueue("[CONTAINER]Direct query: $LdapFilter")
                try {
                    Perform-ADQuery -SearchParams $getAdObjectParams -StreamWriter $streamWriter -Count $count -PrintingThreshold $printingThreshold -TimeoutSeconds $QueryTimeoutSeconds -LogQueue $logQueue
                    Write-Log -Queue $logQueue -Message "[+] Direct query complete ($($count.Value) objects)"
                    if ($count.Value -eq 0) { Write-Log -Queue $logQueue -Message "[!] Warning: 0 objects returned. Check your -LdapFilter and -SearchBase." }
                } catch {
                    Write-Log -Queue $logQueue -Message "[!] Direct query failed: $_"
                    throw
                }
            } else {

            # Each range/letter writes to its own dedicated file.
            # On success the file is kept and the checkpoint key written.
            # On resume, a key present in checkpoint means its file is complete
            # and is skipped. Final output is assembled by concatenating all
            # completed range/letter files — no appending mid-run, no overlaps.
            $splitRangesQ = @(
                @{ Label = 'a-f'; Filter = "(&$LdapFilter(|(name=a*)(name=b*)(name=c*)(name=d*)(name=e*)(name=f*)))";                                                         Letters = @('a','b','c','d','e','f') }
                @{ Label = 'g-m'; Filter = "(&$LdapFilter(|(name=g*)(name=h*)(name=i*)(name=j*)(name=k*)(name=l*)(name=m*)))";                                                 Letters = @('g','h','i','j','k','l','m') }
                @{ Label = 'n-s'; Filter = "(&$LdapFilter(|(name=n*)(name=o*)(name=p*)(name=q*)(name=r*)(name=s*)))";                                                          Letters = @('n','o','p','q','r','s') }
                @{ Label = 't-z'; Filter = "(&$LdapFilter(|(name=t*)(name=u*)(name=v*)(name=w*)(name=x*)(name=y*)(name=z*)))";                                                 Letters = @('t','u','v','w','x','y','z') }
                @{ Label = '0-9'; Filter = "(&$LdapFilter(|(name=0*)(name=1*)(name=2*)(name=3*)(name=4*)(name=5*)(name=6*)(name=7*)(name=8*)(name=9*)))";                      Letters = @('0','1','2','3','4','5','6','7','8','9') }
                @{ Label = 'sym'; Filter = "(&$LdapFilter(|(name=\21*)(name=_*)(name=@*)(name=\24*)(name=\7b*)(name=\7d*)(name=\28*)(name=\29*)))";                                       Letters = @('!','_','@','$','{','}','(',')') }
                @{ Label = 'other'; Filter = "(&$LdapFilter(!(|(name=a*)(name=b*)(name=c*)(name=d*)(name=e*)(name=f*)(name=g*)(name=h*)(name=i*)(name=j*)(name=k*)(name=l*)(name=m*)(name=n*)(name=o*)(name=p*)(name=q*)(name=r*)(name=s*)(name=t*)(name=u*)(name=v*)(name=w*)(name=x*)(name=y*)(name=z*)(name=0*)(name=1*)(name=2*)(name=3*)(name=4*)(name=5*)(name=6*)(name=7*)(name=8*)(name=9*)(name=\21*)(name=_*)(name=@*)(name=\24*)(name=\7b*)(name=\7d*)(name=\28*)(name=\29*))))";                                                    Letters = @() }
            )

            # Track all completed segment files in order for final assembly
            $segmentFiles = [System.Collections.Generic.List[string]]::new()

            # Write segment files to a _segments subdirectory to keep the output folder clean
            $segmentDir = Join-Path (Split-Path -Parent $OutputFilePath) '_segments'
            if (-not (Test-Path $segmentDir)) { New-Item -ItemType Directory -Path $segmentDir -Force | Out-Null }
            $segmentBase = Join-Path $segmentDir (Split-Path -Leaf $OutputFilePath)

            # Re-read checkpoint from disk to get accurate state (handles resume)
            function Read-Checkpoint {
                if (Test-Path $checkpointFile) { return [System.IO.File]::ReadAllLines($checkpointFile) }
                return @()
            }

            foreach ($r in $splitRangesQ) {
                $rKey     = "query::$($r.Label)"
                $rangeFile = "$segmentBase.range_$($r.Label).out"

                # Re-read checkpoint before each range so resume state is current
                $currentCheckpoint = Read-Checkpoint

                if ($currentCheckpoint -contains $rKey) {
                    Write-Log -Queue $logQueue -Message "[+] Skipping checkpointed range: $($r.Label)"
                    if (Test-Path $rangeFile) { $segmentFiles.Add($rangeFile) }
                    continue
                }

                $qp = $getAdObjectParams.Clone()
                $qp['LdapFilter'] = $r.Filter
                $rangeIdx = [array]::IndexOf($splitRangesQ, $r) + 1
                $logQueue.Enqueue("[CONTAINER]Range $rangeIdx/$($splitRangesQ.Count): $($r.Label)")

                $rangeSuccess = $false

                if ($SkipRanges -or $script:PresetSkipSplit) {
                    # SkipRanges: skip range query, fall through to per-letter below
                    # $rangeSuccess stays $false intentionally
                } else {
                $rangeAttempt = 0
                $maxRangeRetries = 3
                while ($rangeAttempt -lt $maxRangeRetries -and -not $rangeSuccess) {
                        $rangeAttempt++
                        # Always append — assembly dedup handles any overlap from prior partial runs
                        $rangeFs    = New-Object System.IO.FileStream($rangeFile, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
                        $rangeSw    = New-Object System.IO.StreamWriter($rangeFs, [System.Text.Encoding]::UTF8)
                        $rangeCount = [ref]0
                        try {
                            Perform-ADQuery -SearchParams $qp -StreamWriter $rangeSw -Count $rangeCount -PrintingThreshold $printingThreshold -TimeoutSeconds $QueryTimeoutSeconds -LogQueue $logQueue -MaxRetries 1
                            $rangeSw.Flush(); $rangeSw.Close(); $rangeFs.Close()
                            $rangeSuccess = $true
                        } catch {
                            $rangeSw.Flush(); $rangeSw.Close(); $rangeFs.Close()
                            # Keep partial file — retries append, assembly deduplicates
                            if ($rangeAttempt -lt $maxRangeRetries) {
                                Write-Log -Queue $logQueue -Message "[!] Range $($r.Label) attempt $rangeAttempt/$maxRangeRetries failed, retrying in 5s: $_"
                                Start-Sleep -Seconds 5
                            } else {
                                Write-Log -Queue $logQueue -Message "[!] Range $($r.Label) failed after $maxRangeRetries attempts, falling back to per-letter: $_"
                            }
                        }
                    }
                } # end if -not SkipRanges

                if ($rangeSuccess) {
                    $count.Value += $rangeCount.Value
                    [System.IO.File]::AppendAllText($checkpointFile, "$rKey`n")
                    $segmentFiles.Add($rangeFile)
                    Write-Log -Queue $logQueue -Message "[+] Range $($r.Label) complete ($($rangeCount.Value) objects)"
                    $logQueue.Enqueue("[COUNT]$($count.Value)")
                } else {
                    # Fall back to per-letter

                    $rangeFailed = $false
                    foreach ($char in $r.Letters) {
                        $lKey      = "query::$char"
                        $letterFile = "$segmentBase.letter_$char.out"

                        # Re-read checkpoint before each letter
                        $currentCheckpoint = Read-Checkpoint

                        if ($currentCheckpoint -contains $lKey) {
                            if (Test-Path $letterFile) { $segmentFiles.Add($letterFile) }
                            continue
                        }

                        $qp2 = $getAdObjectParams.Clone()
                        # Escape special LDAP filter characters in the letter prefix
                        $ldapChar = switch ($char) {
                            '!' { '\21' } '$' { '\24' } '(' { '\28' } ')' { '\29' }
                            '*' { '\2a' } '\' { '\5c' } '{' { '\7b' } '}' { '\7d' }
                            default { $char }
                        }
                        $qp2['LdapFilter'] = "(&$LdapFilter(name=$ldapChar*))"
                        $logQueue.Enqueue("[CONTAINER]Letter: $char (fallback from range $($r.Label))")

                        $letterSuccess = $false
                        $letterAttempt = 0
                        $maxLetterRetries = 3
                        while ($letterAttempt -lt $maxLetterRetries -and -not $letterSuccess) {
                            $letterAttempt++
                            # Always append — assembly dedup handles any overlap from prior partial runs
                            $letterFs    = New-Object System.IO.FileStream($letterFile, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
                            $letterSw    = New-Object System.IO.StreamWriter($letterFs, [System.Text.Encoding]::UTF8)
                            $letterCount = [ref]0
                            try {
                                Perform-ADQuery -SearchParams $qp2 -StreamWriter $letterSw -Count $letterCount -PrintingThreshold $printingThreshold -TimeoutSeconds $QueryTimeoutSeconds -LogQueue $logQueue -MaxRetries 1
                                $letterSw.Flush(); $letterSw.Close(); $letterFs.Close()
                                $letterSuccess = $true
                            } catch {
                                $letterSw.Flush(); $letterSw.Close(); $letterFs.Close()
                                # Keep partial file — retries append, assembly deduplicates
                                if ($letterAttempt -lt $maxLetterRetries) {
                                    Write-Log -Queue $logQueue -Message "[!] Letter '$char' attempt $letterAttempt/$maxLetterRetries failed, retrying in 5s: $_"
                                    Start-Sleep -Seconds 5
                                } else {
                                    Write-Log -Queue $logQueue -Message "[-] Failed letter '$char' after $maxLetterRetries attempts: $_"
                                    $rangeFailed = $true
                                }
                            }
                        }
                        if ($letterSuccess) {
                            $count.Value += $letterCount.Value
                            [System.IO.File]::AppendAllText($checkpointFile, "$lKey`n")
                            $segmentFiles.Add($letterFile)
                            $logQueue.Enqueue("[COUNT]$($count.Value)")
                            Write-Log -Queue $logQueue -Message "[+] Letter '$char' complete ($($letterCount.Value) objects)"
                        }
                    }
                    if (-not $rangeFailed) {
                        [System.IO.File]::AppendAllText($checkpointFile, "$rKey`n")
                    }
                }
            }

            # ── Assemble final output from segment files (dedup by DN) ─────
            Write-Log -Queue $logQueue -Message "[*] Assembling output from $($segmentFiles.Count) segment files (deduplicating by DN)..."
            $seenDNs     = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            $writtenCount = 0
            $dupCount     = 0

            foreach ($seg in $segmentFiles) {
                if (-not (Test-Path $seg)) { continue }
                $segFs     = New-Object System.IO.FileStream($seg, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                $segReader = New-Object System.IO.StreamReader($segFs, [System.Text.Encoding]::UTF8)
                $segLines  = [System.Collections.Generic.List[string]]::new()
                while (-not $segReader.EndOfStream) { $segLines.Add($segReader.ReadLine()) }
                $segReader.Close(); $segFs.Close()
                $blockLines = [System.Collections.Generic.List[string]]::new()
                $blockDN    = $null

                foreach ($line in $segLines) {
                    if ($line -eq '--------------------') {
                        # Flush previous block if it had a DN and wasn't a duplicate
                        if ($blockLines.Count -gt 0) {
                            if ($null -ne $blockDN) {
                                if ($seenDNs.Add($blockDN)) {
                                    foreach ($bl in $blockLines) { $streamWriter.WriteLine($bl) }
                                    $writtenCount++
                                } else {
                                    $dupCount++
                                }
                            } else {
                                # No DN found - write unconditionally to avoid silent data loss
                                foreach ($bl in $blockLines) { $streamWriter.WriteLine($bl) }
                                $writtenCount++
                            }
                        }
                        # Start new block
                        $blockLines = [System.Collections.Generic.List[string]]::new()
                        $blockLines.Add($line)
                        $blockDN = $null
                    } else {
                        $blockLines.Add($line)
                        # Extract DN from block
                        if ($line -match '^distinguishedname: (.+)$') {
                            $blockDN = $Matches[1].Trim()
                        }
                    }
                }
                # Flush final block in file
                if ($blockLines.Count -gt 0) {
                    if ($null -ne $blockDN) {
                        if ($seenDNs.Add($blockDN)) {
                            foreach ($bl in $blockLines) { $streamWriter.WriteLine($bl) }
                            $writtenCount++
                        } else {
                            $dupCount++
                        }
                    } else {
                        # No DN found - write unconditionally to avoid silent data loss
                        foreach ($bl in $blockLines) { $streamWriter.WriteLine($bl) }
                        $writtenCount++
                    }
                }
            }

            $streamWriter.Flush()
            $count.Value = $writtenCount
            Write-Log -Queue $logQueue -Message "[+] Assembly complete: $writtenCount unique objects written, $dupCount duplicates discarded."
            if ($writtenCount -eq 0) { Write-Log -Queue $logQueue -Message "[!] Warning: 0 objects assembled. Check your -LdapFilter and -SearchBase." }
            $logQueue.Enqueue("[COUNT]$writtenCount")

            } # end if -not (SkipRanges/PresetSkipSplit)

        } else {
            # ── SplitSearch mode ──────────────────────────────────────────
            $containerCacheFile = "$OutputFilePath.containers"

            if (Test-Path $containerCacheFile) {
                Write-Output '[*] Loading container list from cache...'
                $topLevelContainers = Get-Content $containerCacheFile |
                    Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                    ForEach-Object { [PSCustomObject]@{ DistinguishedName = $_ } }
                Write-Output "[+] Loaded $($topLevelContainers.Count) containers from cache."
            } else {
                Write-Output "[*] Discovering top level containers for $Server..."
                $resolvedSearchBase = $SearchBase
                if ([string]::IsNullOrEmpty($resolvedSearchBase)) {
                    $rootDSEJob = Start-Job -ScriptBlock {
                        param($srv)
                        $p = @{}
                        if ($srv) { $p['Server'] = $srv }
                        (Get-ADRootDSE @p).defaultNamingContext
                    } -ArgumentList $Server
                    Write-Output '[*] Waiting for RootDSE (up to 120s)...'
                    $done = Wait-Job $rootDSEJob -Timeout 120
                    if ($null -eq $done) {
                        Stop-Job $rootDSEJob; Remove-Job $rootDSEJob -Force
                        Write-Error '[-] Timed out resolving RootDSE after 120s.'
                        return
                    }
                    $resolvedSearchBase = Receive-Job $rootDSEJob
                    Remove-Job $rootDSEJob -Force
                    Write-Output "[*] Auto-discovered SearchBase: $resolvedSearchBase"
                }
                $getAdObjectParams['SearchBase'] = $resolvedSearchBase
                $topLevelContainers = Get-TopLevelContainers -Params $getAdObjectParams
                if ($null -eq $topLevelContainers) { Write-Error '[-] No top-level containers found.'; return }

                $dnList = [System.Collections.Generic.List[string]]::new()
                $topLevelContainers | ForEach-Object {
                    if ($_ -is [Microsoft.ActiveDirectory.Management.ADObject]) {
                        try { Process-AdObject -AdObject $_ -StreamWriter $streamWriter; $count.Value++ } catch {}
                    }
                    if (-not [string]::IsNullOrWhiteSpace($_.DistinguishedName)) { $dnList.Add($_.DistinguishedName) }
                }
                [System.IO.File]::WriteAllLines($containerCacheFile, $dnList)
                Write-Output "[+] Cached $($topLevelContainers.Count) containers."
            }

            # Query domain object on fresh runs only — BofHound requires it to resolve SIDs
            # Skipped on resume since it was already written in the initial run
            if (-not $isResume) {
                $dcSearchParams = @{ Properties = '*'; LdapFilter = '(objectClass=domain)'; ResultPageSize = $PageSize }
                if ($Server)     { $dcSearchParams['Server']     = $Server }
                if ($Credential) { $dcSearchParams['Credential'] = $Credential }
                $logQueue.Enqueue('[CONTAINER]Domain object')
                Perform-ADQuery -SearchParams $dcSearchParams -StreamWriter $streamWriter -Count $count -PrintingThreshold $printingThreshold -TimeoutSeconds $QueryTimeoutSeconds -LogQueue $logQueue
            }

            Write-Output "[+] Found $($topLevelContainers.Count) top-level containers."
            $processedContainers = [System.Collections.Generic.List[string]]::new()

            $splitRanges = @(
                @{ Label = 'a-f'; Filter = '(|(name=a*)(name=b*)(name=c*)(name=d*)(name=e*)(name=f*))' }
                @{ Label = 'g-m'; Filter = '(|(name=g*)(name=h*)(name=i*)(name=j*)(name=k*)(name=l*)(name=m*))' }
                @{ Label = 'n-s'; Filter = '(|(name=n*)(name=o*)(name=p*)(name=q*)(name=r*)(name=s*))' }
                @{ Label = 't-z'; Filter = '(|(name=t*)(name=u*)(name=v*)(name=w*)(name=x*)(name=y*)(name=z*))' }
                @{ Label = '0-9'; Filter = '(|(name=0*)(name=1*)(name=2*)(name=3*)(name=4*)(name=5*)(name=6*)(name=7*)(name=8*)(name=9*))' }
                @{ Label = 'sym'; Filter = '(|(name=\21*)(name=_*)(name=@*)(name=\24*)(name=\7b*)(name=\7d*)(name=\28*)(name=\29*))' }
            )
            $singleLetters = [char[]](97..122) + [char[]](48..57) + @('!', '_', '@', '$', '{', '}', '(', ')')

            # Re-read checkpoint fresh from disk before filtering pending containers
            $checkpointedContainers = if (Test-Path $checkpointFile) { [System.IO.File]::ReadAllLines($checkpointFile) } else { @() }

            $pendingContainers = $topLevelContainers | Where-Object {
                $dn = $_.DistinguishedName
                if ([string]::IsNullOrWhiteSpace($dn)) { return $false }
                if ($checkpointedContainers -contains $dn) { return $false }
                $allDone = $true
                foreach ($r in $splitRanges) {
                    if (-not ($checkpointedContainers -contains "$dn::$($r.Label)")) { $allDone = $false; break }
                }
                if ($allDone) {
                    Write-Output "[+] Skipping fully-checkpointed container: $dn"
                    [System.IO.File]::AppendAllText($checkpointFile, "$dn`n")
                    return $false
                }
                return $true
            }

            $skipped = $topLevelContainers.Count - @($pendingContainers).Count
            if ($skipped -gt 0) { Write-Output "[+] Skipping $skipped completed containers." }
            Write-Output "[*] $(@($pendingContainers).Count) containers to process."

            $objectClassMapping = Get-ObjectClassMapping

            $rsScriptBlock = {
                param($containerDN, $adParams, $checkpointFile, $mutexName,
                      $splitRanges, $singleLetters, $objectClassMapping, $originalFilter,
                      $timeoutSeconds)

                $mutex = [System.Threading.Mutex]::OpenExisting($mutexName)

                function Checkpoint-Write($key) {
                    try {
                        $mutex.WaitOne() | Out-Null
                        [System.IO.File]::AppendAllText($checkpointFile, "$key`n")
                    } finally {
                        $mutex.ReleaseMutex()
                    }
                }

                function Checkpoint-Read {
                    try {
                        $mutex.WaitOne() | Out-Null
                        if (Test-Path $checkpointFile) { return [System.IO.File]::ReadAllLines($checkpointFile) }
                        return @()
                    } finally {
                        $mutex.ReleaseMutex()
                    }
                }

                $checkpointed = Checkpoint-Read

                $sb   = New-Object System.Text.StringBuilder
                $done = [ref]0

                $ignoredProps = @('CanonicalName', 'PropertyNames', 'AddedProperties', 'RemovedProperties',
                    'ModifiedProperties', 'PropertyCount', 'repsTo', 'ProtectedFromAccidentalDeletion',
                    'sDRightsEffective', 'modifyTimeStamp', 'Modified', 'createTimeStamp', 'Created')

                function Map-OC($obj) {
                    foreach ($c in @($obj.ObjectClass) | Sort-Object -Descending) {
                        if ($objectClassMapping.ContainsKey($c)) { return $objectClassMapping[$c] }
                    }
                    return $null
                }

                function Write-Obj($obj) {
                    $type = Map-OC $obj
                    if ($null -eq $type) {
                        $type = ($obj.ObjectClass | Sort-Object -Descending) -join ', '
                        if ([string]::IsNullOrWhiteSpace($type)) { return }
                    }
                    [void]$sb.AppendLine('--------------------')
                    foreach ($property in $obj.PSObject.Properties) {
                        try {
                            $name  = $property.Name.ToLower()
                            $value = $property.Value
                            if ($null -eq $value -or ($value -is [string] -and [string]::IsNullOrWhiteSpace($value)) -or $ignoredProps -contains $name) { continue }

                            $isDateTime   = $value -is [datetime]
                            $isByteArray  = $value -is [byte[]]
                            $isGuid       = $value -is [guid]
                            $isCollection = $value -is [Microsoft.ActiveDirectory.Management.ADPropertyValueCollection]
                            $fileTimeAttrs = @('lastlogontimestamp','lastlogon','lastlogoff','pwdlastset','accountexpires','badpasswordtime','lockouttime')

                            switch ($name) {
                                'ntsecuritydescriptor' {
                                    if ($null -ne $value) {
                                        $bin = $value.GetSecurityDescriptorBinaryForm()
                                        if ($bin.Length -gt 0) { [void]$sb.AppendLine("$name`: $([System.Convert]::ToBase64String($bin))") }
                                    }
                                    break
                                }
                                'objectclass' {
                                    $classes = @($value)
                                    $mapped  = $null
                                    foreach ($c in ($classes | Sort-Object -Descending)) {
                                        if ($objectClassMapping.ContainsKey($c)) { $mapped = $objectClassMapping[$c]; break }
                                    }
                                    if ($mapped) { [void]$sb.AppendLine("$name`: $mapped") }
                                    else { [void]$sb.AppendLine("$name`: $($classes -join ', ')") }
                                    break
                                }
                                default {
                                    if ($isDateTime) {
                                        [void]$sb.AppendLine("$name`: $('{0:yyyyMMddHHmmss.0Z}' -f $value.ToUniversalTime())")
                                    } elseif ($value -is [Int64] -and $fileTimeAttrs -contains $name) {
                                        if ($value -gt 0 -and $value -ne [Int64]::MaxValue) { [void]$sb.AppendLine("$name`: $('{0:yyyyMMddHHmmss.0Z}' -f [datetime]::FromFileTimeUtc($value))") }
                                    } elseif ($isByteArray) {
                                        if ($value.Length -gt 0) { [void]$sb.AppendLine("$name`: $([System.Convert]::ToBase64String($value))") }
                                    } elseif ($isGuid) {
                                        [void]$sb.AppendLine("$name`: $value")
                                    } elseif ($isCollection) {
                                        switch ($name) {
                                            'dscorepropagatondata' {
                                                $latestDate = $null
                                                foreach ($date in $value) {
                                                    if ($date -is [datetime] -and ($null -eq $latestDate -or $date -gt $latestDate)) { $latestDate = $date }
                                                }
                                                if ($null -ne $latestDate) { [void]$sb.AppendLine("$name`: $('{0:yyyyMMddHHmmss.0Z}' -f $latestDate.ToUniversalTime())") }
                                                break
                                            }
                                            'cacertificate' {
                                                if ($value.Count -gt 0 -and $value[0].Length -gt 0) { [void]$sb.AppendLine("$name`: $([System.Convert]::ToBase64String($value[0]))") }
                                                break
                                            }
                                            'usercertificate' {
                                                if ($value.Count -gt 0 -and $value[0].Length -gt 0) { [void]$sb.AppendLine("$name`: $([System.Convert]::ToBase64String($value[0]))") }
                                                break
                                            }
                                            'authorityrevocationlist' {
                                                # empty value — skip
                                                break
                                            }
                                            default {
                                                $joined = ($value | ForEach-Object { $_.ToString() }) -join ', '
                                                [void]$sb.AppendLine("$name`: $joined")
                                                break
                                            }
                                        }
                                    } else {
                                        [void]$sb.AppendLine("$name`: $value")
                                    }
                                    break
                                }
                            }
                        } catch {}
                    }
                }

                function Run-Query($params) {
                    $p2 = $params.Clone()
                    if ($p2.ContainsKey('Server') -and $timeoutSeconds -gt 0) {
                        try {
                            $sessionOpts = New-ADSessionOption -OperationTimeout ([TimeSpan]::FromSeconds($timeoutSeconds)) -ConnectTimeout ([TimeSpan]::FromSeconds($timeoutSeconds))
                            $p2['SessionOption'] = $sessionOpts
                        } catch {}
                    }
                    Get-ADObject @p2 | ForEach-Object { try { Write-Obj $_ } catch {}; $done.Value++ }
                }

                $p = $adParams.Clone()
                $p['SearchBase'] = $containerDN
                $containerFailed = $false

                $wholeKey = "$containerDN::*"
                if (-not ($checkpointed -contains $wholeKey)) {
                    try {
                        $p['LdapFilter'] = $originalFilter
                        Run-Query $p
                        Checkpoint-Write $wholeKey
                        foreach ($r in $splitRanges) { Checkpoint-Write "$containerDN::$($r.Label)" }
                        return @{ DN = $containerDN; Failed = $false; Count = $done.Value; Output = $sb.ToString() }
                    } catch {
                        # Fall through to range split
                    }
                } else {
                    return @{ DN = $containerDN; Failed = $false; Count = 0; Output = '' }
                }

                foreach ($r in $splitRanges) {
                    $rKey = "$containerDN::$($r.Label)"
                    if ($checkpointed -contains $rKey) { continue }
                    $p['LdapFilter'] = "(&$originalFilter$($r.Filter))"
                    try {
                        Run-Query $p
                        Checkpoint-Write $rKey
                    } catch {
                        $rangeFailed = $false
                        foreach ($char in $singleLetters) {
                            $lKey = "$containerDN::$char"
                            if ($checkpointed -contains $lKey) { continue }
                            $ldapChar2 = switch ($char) {
                                '!' { '\21' } '$' { '\24' } '(' { '\28' } ')' { '\29' }
                                '*' { '\2a' } '\' { '\5c' } '{' { '\7b' } '}' { '\7d' }
                                '@' { '@' } '_' { '_' }
                                default { $char }
                            }
                            $p['LdapFilter'] = "(&$originalFilter(name=$ldapChar2*))"
                            try {
                                Run-Query $p
                                Checkpoint-Write $lKey
                            } catch {
                                $rangeFailed = $true; $containerFailed = $true
                            }
                        }
                        if (-not $rangeFailed) { Checkpoint-Write $rKey }
                    }
                }

                return @{ DN = $containerDN; Failed = $containerFailed; Count = $done.Value; Output = $sb.ToString() }
            }

            $mutexName      = 'RSATHoundCheckpoint'
            $iss            = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
            $pool           = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(1, $MaxParallel, $iss, $Host)
            $pool.Open()

            $activeRunspaces = @()
            $pendingList     = @($pendingContainers)
            $pendingIdx      = 0
            $originalFilter  = $LdapFilter

            while ($pendingIdx -lt $pendingList.Count -or $activeRunspaces.Count -gt 0) {
                while ($activeRunspaces.Count -lt $MaxParallel -and $pendingIdx -lt $pendingList.Count) {
                    $container = $pendingList[$pendingIdx]; $pendingIdx++
                    $dn = $container.DistinguishedName
                    Write-Log -Queue $logQueue -Message "[*] Starting: $dn"
                    $logQueue.Enqueue("[CONTAINER]$dn")
                    $ps = [System.Management.Automation.PowerShell]::Create()
                    $ps.RunspacePool = $pool
                    [void]$ps.AddScript($rsScriptBlock).AddArgument($dn).AddArgument($getAdObjectParams).AddArgument($checkpointFile).AddArgument($mutexName).AddArgument($splitRanges).AddArgument($singleLetters).AddArgument($objectClassMapping).AddArgument($originalFilter).AddArgument($QueryTimeoutSeconds)
                    $handle = $ps.BeginInvoke()
                    $activeRunspaces += [PSCustomObject]@{ PS = $ps; Handle = $handle; DN = $dn }
                }

                $remaining = @()
                foreach ($rs in $activeRunspaces) {
                    if ($rs.Handle.IsCompleted) {
                        $result = $rs.PS.EndInvoke($rs.Handle)
                        $rs.PS.Dispose()
                        $dn = $rs.DN
                        if ($result -and -not $result.Failed) {
                            if ($result.Output) { $streamWriter.Write($result.Output); $streamWriter.Flush() }
                            $count.Value += $result.Count
                            $processedContainers.Add($dn)
                            $logQueue.Enqueue("[COUNT]$($count.Value)")
                            try {
                                $checkpointMutex.WaitOne() | Out-Null
                                [System.IO.File]::AppendAllText($checkpointFile, "$dn`n")
                            } finally {
                                $checkpointMutex.ReleaseMutex()
                            }
                            Write-Log -Queue $logQueue -Message "[+] Done: $dn ($($result.Count) objects)"
                        } else {
                            $unprocessedContainers.Add($dn)
                            [System.IO.File]::AppendAllText("$checkpointFile.failed", "$dn`n")
                            Write-Log -Queue $logQueue -Message "[-] Failed: $dn"
                        }
                    } else { $remaining += $rs }
                }
                $activeRunspaces = $remaining

                if ($activeRunspaces.Count -ge $MaxParallel -or ($pendingIdx -ge $pendingList.Count -and $activeRunspaces.Count -gt 0)) {
                    Start-Sleep -Milliseconds 500
                }
            }

            $pool.Close(); $pool.Dispose(); $pool = $null

            Write-Log -Queue $logQueue -Message "Processed $($count.Value) objects in total."
            if ($processedContainers.Count -gt 0) { Write-Log -Queue $logQueue -Message "[+] Successfully processed $($processedContainers.Count) containers." }
            if ($unprocessedContainers.Count -gt 0) {
                Write-Log -Queue $logQueue -Message "`n[-] Failed containers (saved to $checkpointFile.failed):"
                $unprocessedContainers | ForEach-Object { Write-Log -Queue $logQueue -Message "    - $_" }
            }
        }

        $summaryLine = "Retrieved $($count.Value) results total"
        $streamWriter.WriteLine($summaryLine)
        $logQueue.Enqueue("[COUNT]$($count.Value)")

    } catch {
        $summaryLine = "Retrieved $($count.Value) results total (run ended with error)"
        Write-Log -Queue $logQueue -Message "[!] Fatal error: $_"
        $logQueue.Enqueue('[STATUS]Error')
    } finally {
        if ($null -ne $pool) { try { $pool.Close(); $pool.Dispose() } catch {} }
        try { $checkpointMutex.Dispose() } catch {}
        if ($null -ne $streamWriter) { try { $streamWriter.Flush(); $streamWriter.Close() } catch {} }
        if ($null -ne $fs)           { try { $fs.Close() } catch {} }
        if ($summaryLine) {
            Write-Log -Queue $logQueue -Message "Objects have been processed and written to $OutputFilePath"
            Write-Log -Queue $logQueue -Message $summaryLine
            Write-Log -Queue $logQueue -Message '==================================================='
            if (-not ($summaryLine -match 'error')) { $logQueue.Enqueue('[STATUS]Complete') }
            Start-Sleep -Milliseconds 1200
        }
        $logCts.Cancel()
    }

    # Clean checkpoint only on fully successful run
    if ($unprocessedContainers.Count -eq 0 -and -not ($summaryLine -match 'error')) {
        if (Test-Path $checkpointFile) { Remove-Item $checkpointFile -Force; Write-Output '[+] Checkpoint file removed (clean run)' }
        if ($SplitSearch) {
            $containerCacheFile = "$OutputFilePath.containers"
            if (Test-Path $containerCacheFile) { Remove-Item $containerCacheFile -Force; Write-Output '[+] Container cache removed (clean run)' }
        }
        $segDir = Join-Path (Split-Path -Parent $OutputFilePath) '_segments'
        if (Test-Path $segDir) { Remove-Item $segDir -Recurse -Force; Write-Output '[+] Segments directory removed (clean run)' }
    }

    if ($Recurse -and $unprocessedContainers.Count -gt 0) {
        Write-Output "[*] Current SearchBase is $SearchBase"
        Write-Output "[*] Attempting to recurse $($unprocessedContainers.Count) failed containers/OUs:"
        foreach ($failedContainer in $unprocessedContainers) {
            Write-Output $failedContainer
            $recurseParams = @{
                OutputFilePath = "$($failedContainer.Split(',')[0].Split('=')[1])_$OutputFilePath"
                SearchBase     = $failedContainer
                SplitSearch    = $true
                Recurse        = $true
            }
            if ($Server)          { $recurseParams['Server']          = $Server }
            if ($Credential)      { $recurseParams['Credential']      = $Credential }
            if ($ParsedContainers){ $recurseParams['ParsedContainers']= $ParsedContainers }
            if ($LdapFilter)      { $recurseParams['LdapFilter']      = $LdapFilter }
            Write-Output "[+] Attempting to recurse $failedContainer"
            RSATHound @recurseParams
        }
    }
}

function Get-ObjectClassMapping {
    return @{
        'applicationSettings'                  = 'top, applicationSettings, nTFRSSettings'
        'builtinDomain'                        = 'top, builtinDomain'
        'classStore'                           = 'top, classStore'
        'container'                            = 'top, container'
        'groupPolicyContainer'                 = 'top, container, groupPolicyContainer'
        'msImaging-PSPs'                       = 'top, container, msImaging-PSPs'
        'rpcContainer'                         = 'top, container, rpcContainer'
        'dfsConfiguration'                     = 'top, dfsConfiguration'
        'dnsNode'                              = 'top, dnsNode'
        'dnsZone'                              = 'top, dnsZone'
        'domainDNS'                            = 'top, domain, domainDNS'
        'fileLinkTracking'                     = 'top, fileLinkTracking'
        'linkTrackObjectMoveTable'             = 'top, fileLinkTracking, linkTrackObjectMoveTable'
        'linkTrackVolumeTable'                 = 'top, fileLinkTracking, linkTrackVolumeTable'
        'foreignSecurityPrincipal'             = 'top, foreignSecurityPrincipal'
        'group'                                = 'top, group'
        'infrastructureUpdate'                 = 'top, infrastructureUpdate'
        'ipsecFilter'                          = 'top, ipsecBase, ipsecFilter'
        'ipsecISAKMPPolicy'                    = 'top, ipsecBase, ipsecISAKMPPolicy'
        'ipsecNegotiationPolicy'               = 'top, ipsecBase, ipsecNegotiationPolicy'
        'ipsecNFA'                             = 'top, ipsecBase, ipsecNFA'
        'ipsecPolicy'                          = 'top, ipsecBase, ipsecPolicy'
        'domainPolicy'                         = 'top, leaf, domainPolicy'
        'secret'                               = 'top, leaf, secret'
        'trustedDomain'                        = 'top, leaf, trustedDomain'
        'lostAndFound'                         = 'top, lostAndFound'
        'msDFSR-Content'                       = 'top, msDFSR-Content'
        'msDFSR-ContentSet'                    = 'top, msDFSR-ContentSet'
        'msDFSR-GlobalSettings'                = 'top, msDFSR-GlobalSettings'
        'msDFSR-LocalSettings'                 = 'top, msDFSR-LocalSettings'
        'msDFSR-Member'                        = 'top, msDFSR-Member'
        'msDFSR-ReplicationGroup'              = 'top, msDFSR-ReplicationGroup'
        'msDFSR-Subscriber'                    = 'top, msDFSR-Subscriber'
        'msDFSR-Subscription'                  = 'top, msDFSR-Subscription'
        'msDFSR-Topology'                      = 'top, msDFSR-Topology'
        'msDS-PasswordSettingsContainer'       = 'top, msDS-PasswordSettingsContainer'
        'msDS-QuotaContainer'                  = 'top, msDS-QuotaContainer'
        'msTPM-InformationObjectsContainer'    = 'top, msTPM-InformationObjectsContainer'
        'organizationalUnit'                   = 'top, organizationalUnit'
        'contact'                              = 'top, person, organizationalPerson, contact'
        'user'                                 = 'top, person, organizationalPerson, user'
        'computer'                             = 'top, person, organizationalPerson, user, computer'
        'rIDManager'                           = 'top, rIDManager'
        'rIDSet'                               = 'top, rIDSet'
        'samServer'                            = 'top, securityObject, samServer'
        'msExchSystemObjectsContainer'         = 'top, container, msExchSystemObjectsContainer'
        'msRTCSIP-ApplicationContacts'         = 'top, container, msRTCSIP-ApplicationContacts'
        'msRTCSIP-ArchivingServer'             = 'top, container, msRTCSIP-ArchivingServer'
        'msRTCSIP-ConferenceDirectories'       = 'top, container, msRTCSIP-ConferenceDirectories'
        'msRTCSIP-ConferenceDirectory'         = 'top, container, msRTCSIP-ConferenceDirectory'
        'msRTCSIP-Domain'                      = 'top, container, msRTCSIP-Domain'
        'msRTCSIP-EdgeProxy'                   = 'top, container, msRTCSIP-EdgeProxy'
        'msRTCSIP-GlobalContainer'             = 'top, container, msRTCSIP-GlobalContainer'
        'msRTCSIP-GlobalTopologySetting'       = 'top, container, msRTCSIP-GlobalTopologySetting'
        'msRTCSIP-GlobalTopologySettings'      = 'top, container, msRTCSIP-GlobalTopologySettings'
        'msRTCSIP-GlobalUserPolicy'            = 'top, container, msRTCSIP-GlobalUserPolicy'
        'msRTCSIP-LocalNormalization'          = 'top, container, msRTCSIP-LocalNormalization'
        'msRTCSIP-LocalNormalizations'         = 'top, container, msRTCSIP-LocalNormalizations'
        'msRTCSIP-LocationContactMapping'      = 'top, container, msRTCSIP-LocationContactMapping'
        'msRTCSIP-LocationContactMappings'     = 'top, container, msRTCSIP-LocationContactMappings'
        'msRTCSIP-LocationProfile'             = 'top, container, msRTCSIP-LocationProfile'
        'msRTCSIP-LocationProfiles'            = 'top, container, msRTCSIP-LocationProfiles'
        'msRTCSIP-MCUFactories'                = 'top, container, msRTCSIP-MCUFactories'
        'msRTCSIP-MCUFactory'                  = 'top, container, msRTCSIP-MCUFactory'
        'msRTCSIP-MonitoringServer'            = 'top, container, msRTCSIP-MonitoringServer'
        'msRTCSIP-PhoneRoute'                  = 'top, container, msRTCSIP-PhoneRoute'
        'msRTCSIP-PhoneRoutes'                 = 'top, container, msRTCSIP-PhoneRoutes'
        'msRTCSIP-Policies'                    = 'top, container, msRTCSIP-Policies'
        'msRTCSIP-Pool'                        = 'top, container, msRTCSIP-Pool'
        'msRTCSIP-Pools'                       = 'top, container, msRTCSIP-Pools'
        'msRTCSIP-RouteUsage'                  = 'top, container, msRTCSIP-RouteUsage'
        'msRTCSIP-RouteUsages'                 = 'top, container, msRTCSIP-RouteUsages'
        'msRTCSIP-TrustedMCU'                  = 'top, container, msRTCSIP-TrustedMCU'
        'msRTCSIP-TrustedMCUs'                 = 'top, container, msRTCSIP-TrustedMCUs'
        'msRTCSIP-TrustedProxies'              = 'top, container, msRTCSIP-TrustedProxies'
        'msRTCSIP-TrustedServer'               = 'top, container, msRTCSIP-TrustedServer'
        'msRTCSIP-TrustedService'              = 'top, container, msRTCSIP-TrustedService'
        'msRTCSIP-TrustedServices'             = 'top, container, msRTCSIP-TrustedServices'
        'msRTCSIP-TrustedWebComponentsServer'  = 'top, container, msRTCSIP-TrustedWebComponentsServer'
        'msRTCSIP-TrustedWebComponentsServers' = 'top, container, msRTCSIP-TrustedWebComponentsServers'
        'msWMI-Som'                            = 'top, msWMI-Som'
        'nTFRSReplicaSet'                      = 'top, nTFRSReplicaSet'
        'packageRegistration'                  = 'top, packageRegistration'
        'msDS-GroupManagedServiceAccount'      = 'top, person, organizationalPerson, user, computer, msDS-GroupManagedServiceAccount'
        'pKIEnrollmentService'                 = 'top, pKIEnrollmentService'
        'nTFRSSettings'                        = 'top, applicationSettings, nTFRSSettings'
        'rpcServer'                            = 'top, leaf, connectionPoint, rpcEntry, rpcServer'
        'rpcServerElement'                     = 'top, leaf, connectionPoint, rpcEntry, rpcServerElement'
        'serviceConnectionPoint'               = 'top, leaf, connectionPoint, serviceConnectionPoint'
        'msRTCSIP-ApplicationServerService'    = 'top, leaf, connectionPoint, serviceConnectionPoint, msRTCSIP-ApplicationServerService'
        'msRTCSIP-MCUFactoryService'           = 'top, leaf, connectionPoint, serviceConnectionPoint, msRTCSIP-MCUFactoryService'
        'msRTCSIP-PoolService'                 = 'top, leaf, connectionPoint, serviceConnectionPoint, msRTCSIP-PoolService'
        'msRTCSIP-Service'                     = 'top, leaf, connectionPoint, serviceConnectionPoint, msRTCSIP-Service'
        'msRTCSIP-WebComponentsService'        = 'top, leaf, connectionPoint, serviceConnectionPoint, msRTCSIP-WebComponentsService'
        'pKICertificateTemplate'               = 'top, pKICertificateTemplate'
        'certificationAuthority'               = 'top, certificationAuthority'
        'msPKI-Enterprise-Oid'                 = 'top, msPKI-Enterprise-Oid'
        'msDS-PasswordSettings'                = 'top, msDS-PasswordSettings'
        'nTDSDSA'                              = 'top, applicationSettings, nTDSDSA'
        'server'                               = 'top, server'
        'site'                                 = 'top, site'
        'subnet'                               = 'top, subnet'
        'siteLink'                             = 'top, siteLink'
        'printQueue'                           = 'top, printQueue'
    }
}

function Print-Logo {
    Write-Output ""
    Write-Output "RSATHound  |  Active Directory enumeration via ADWS (port 9389)"
    Write-Output "Run with -Help for full usage and preset reference"
    Write-Output ""
}

function Print-Help {
    Print-Logo
    $help = @'

SYNTAX:
    RSATHound -OutputFilePath <string> [-Server <string>]
              [-LdapFilter <string>] [-SearchBase <string>]
              [-PageSize <int>] [-QueryTimeoutSeconds <int>]
              [-Credential <pscredential>]
              [-Preset <string>] [-ScanACLs <string>]
              [-ScanACLsTarget <string>] [-ScanACLsIdentity <string>]
              [-SplitSearch] [-SkipRanges] [-Letter <char>] [-MaxParallel <int>]
              [-ParsedContainers <string>] [-Recurse] [-Certificates] [-Help]

CORE PARAMETERS:
    -Server                 DC to query (IP or hostname)
    -OutputFilePath         [Required] Output file path
    -LdapFilter             Custom LDAP filter. Default: (ObjectGuid=*)
    -SearchBase             Base DN. Auto-discovered from RootDSE if omitted
    -PageSize               ADWS page size. Default: 1000. Use 50-100 over tunnels
    -QueryTimeoutSeconds    Per-query timeout. Default: 300
    -Credential             PSCredential for alternate credentials

COLLECTION MODES:
    -SplitSearch            Split by top-level container (large domains)
    -SkipRanges             Skip range queries, go straight to per-letter
    -Letter <char>          Restrict to objects whose name starts with this character. Cannot combine with -SplitSearch.
                            Quote special characters: -Letter '(' -Letter '$'
    -MaxParallel <int>      Max parallel runspaces for SplitSearch. Default: 4
    -Certificates           Enumerate PKI/ADCS objects under Configuration NC
    -Preset <string>        Built-in targeted query (see PRESETS below)
    -ScanACLs <class>       Scan for dangerous ACEs (see SCAN ACLs below)
    -ParsedContainers       File of already-processed DNs to skip (SplitSearch only)
    -Recurse                Recursively process failed containers (SplitSearch only)

RESUME:
    Re-run with the same -OutputFilePath to resume an interrupted collection.
    Checkpoint is auto-loaded from <OutputFilePath>.checkpoint.
    Completed ranges/letters are skipped. Output is appended on resume.
    Delete the .checkpoint file to force a fresh run.

PRESETS:
    ADCS                    PKI objects: CAs, templates, OIDs (Configuration NC)
    AdminCount              Users with adminCount=1
    ASREPRoast              Users with pre-authentication disabled
    BadSuccessor            dMSA objects (requires WS2025 DC)
    BadSuccessorKDS         KDS Root Key objects
    Computers               All computer objects
    ConstrainedDelegation   Accounts with msDS-AllowedToDelegateTo set
    DisabledAccounts        Disabled user accounts
    DnsAdmins               Recursive members of DnsAdmins
    DomainAdmins            Recursive members of Domain Admins
    EnterpriseAdmins        Recursive members of Enterprise Admins
    Exchange                Exchange server objects in Configuration NC
    FineGrainedPSO          Fine-grained password policy objects
    gMSA                    Group Managed Service Accounts
    GPOs                    Group Policy Container objects
    Kerberoast              Enabled users with SPNs set (excludes krbtgt)
    LAPS                    Computers with LAPS data (legacy ms-Mcs-AdmPwd or Windows LAPS)
    LAPSv2                  Computers with Windows LAPS (msLAPS-EncryptedPassword)
                            Note: requires read access to LAPS attributes. Standard domain
                            users get 0 results even if LAPS is deployed — needs explicit
                            delegation or equivalent rights to read ms-Mcs-AdmPwd / msLAPS-*.
    MachineAccountQuota     Domain object (ms-DS-MachineAccountQuota)
    MSSQL                   User accounts with MSSQLSvc SPNs
    NeverLogon              Enabled users with no recorded logon
    PasswordIssues          Enabled users: pwd never expires, not required, or reversible
    PreWindows2000          Pre-Windows 2000 Compatible Access group (membership = broad read access)
    ProtectedUsers          Recursive members of Protected Users
    RBCD                    Objects with msDS-AllowedToActOnBehalfOfOtherIdentity set
    SCCM                    SCCM site and management point objects
    SchemaAdmins            Recursive members of Schema Admins
    ServiceAccounts         All user accounts with SPNs set (superset of Kerberoast)
    ShadowCredentials       Objects with msDS-KeyCredentialLink set
    SIDHistory              Objects with sIDHistory set
    Sites                   AD site objects
    StaleComputers          Enabled computers with no logon in 90+ days, or never logged on
    Subnets                 AD subnet objects
    Trusts                  Domain trust objects
    UnconstrainedDelegation Computers with unconstrained delegation (excludes DCs)

    Note: DCSync rights cannot be enumerated via LDAP filter. Use -ScanACLs Domain
    and filter the CSV for replication GUIDs (1131f6aa-..., 1131f6ad-...).

SCAN ACLs:
    Privileged              Domain object + adminCount=1 groups + GPOs + top-level OUs
    Domain                  Domain object only
    Groups                  All group objects
    OUs                     All Organizational Units
    GPOs                    All Group Policy Containers
    Users                   All user objects
    Computers               All computer objects
    All                     All of the above

    Rights flagged: GenericAll, GenericWrite, WriteDACL, WriteOwner,
                    WriteProperty, AllExtendedRights, Self
    Output: <OutputFilePath>.acls.csv (skips SYSTEM, DA, EA, Administrators)

    -ScanACLsTarget <string>    Scan ACLs on a single object. Accepts sAMAccountName or DN.
                                Example: -ScanACLsTarget "Domain Admins"
                                         -ScanACLsTarget "CN=Domain Admins,CN=Users,DC=corp,DC=local"

    -ScanACLsIdentity <string>  Filter output to ACEs matching this identity.
                                Accepts sAMAccountName, SID, or partial name.
                                Example: -ScanACLsIdentity jdoe
                                         -ScanACLsIdentity S-1-5-21-...-1234

EXAMPLES:
    RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\kerberoast.log -Preset Kerberoast
    RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\adcs.log -Preset ADCS
    RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\msol.log -LdapFilter "(sAMAccountName=MSOL_abc123)" -SkipRanges
    RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLs Privileged
    RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLs Privileged -ScanACLsIdentity jdoe
    RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLsTarget "Domain Admins"
    RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\full.log -SplitSearch
    RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\users.log -LdapFilter "(objectClass=user)" -QueryTimeoutSeconds 3600 -PageSize 50 -SkipRanges

    $cred = Get-Credential
    RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\kerberoast.log -Preset Kerberoast -Credential $cred

BOFHOUND:
    ConvertTo-BofHound -InputPath C:\output\domain1

    Stages output files with .log extension and normalised line endings,
    then prints the BofHound command. Specify your own output directory when running BofHound.

'@
    Write-Host $help
}

function Process-AdObject {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [Microsoft.ActiveDirectory.Management.ADObject]$AdObject,
        [Parameter(Mandatory = $true)]
        [System.IO.StreamWriter]$StreamWriter
    )

    $ignoredValues = @(
        'CanonicalName', 'PropertyNames', 'AddedProperties', 'RemovedProperties',
        'ModifiedProperties', 'PropertyCount', 'repsTo', 'ProtectedFromAccidentalDeletion',
        'sDRightsEffective', 'modifyTimeStamp', 'Modified', 'createTimeStamp', 'Created'
    )

    $objectClassMapping = Get-ObjectClassMapping

    if ($null -eq $AdObject) { return }

    $outputLines = New-Object System.Collections.Generic.List[string]
    $outputLines.Add('--------------------')

    foreach ($property in $AdObject.PSObject.Properties) {
        try {
            $name  = $property.Name.ToLower()
            $value = $property.Value

            if ($null -eq $value -or ($value -is [string] -and [string]::IsNullOrWhiteSpace($value)) -or $ignoredValues -contains $name) { continue }

            $isDateTime   = $value -is [datetime]
            $isByteArray  = $value -is [byte[]]
            $isGuid       = $value -is [guid]
            $isCollection = $value -is [Microsoft.ActiveDirectory.Management.ADPropertyValueCollection]

            switch ($name) {
                'ntsecuritydescriptor' {
                    if ($null -ne $value) {
                        $binaryForm = $value.GetSecurityDescriptorBinaryForm()
                        if ($binaryForm.Length -gt 0) { $outputLines.Add("$name`: $([System.Convert]::ToBase64String($binaryForm))") }
                    }
                    break
                }
                'objectclass' {
                    $classes = @($value)
                    $mapped  = $null
                    foreach ($c in ($classes | Sort-Object -Descending)) {
                        if ($objectClassMapping.ContainsKey($c)) { $mapped = $objectClassMapping[$c]; break }
                    }
                    if ($mapped) { $outputLines.Add("$name`: $mapped") }
                    else { $outputLines.Add("$name`: $($classes -join ', ')") }
                    break
                }
                default {
                    if ($isDateTime) {
                        $outputLines.Add("$name`: $('{0:yyyyMMddHHmmss.0Z}' -f $value.ToUniversalTime())")
                    } elseif ($value -is [Int64] -and @('lastlogontimestamp','lastlogon','lastlogoff','pwdlastset','accountexpires','badpasswordtime','lockouttime') -contains $name) {
                        if ($value -gt 0 -and $value -ne [Int64]::MaxValue) { $outputLines.Add("$name`: $('{0:yyyyMMddHHmmss.0Z}' -f [datetime]::FromFileTimeUtc($value))") }
                    } elseif ($isByteArray) {
                        if ($value.Length -gt 0) { $outputLines.Add("$name`: $([System.Convert]::ToBase64String($value))") }
                    } elseif ($isGuid) {
                        $outputLines.Add("$name`: $value")
                    } elseif ($isCollection) {
                        switch ($name) {
                            'dscorepropagatondata' {
                                $latestDate = $null
                                foreach ($date in $value) {
                                    if ($date -is [datetime] -and ($null -eq $latestDate -or $date -gt $latestDate)) { $latestDate = $date }
                                }
                                if ($null -ne $latestDate) { $outputLines.Add("$name`: $('{0:yyyyMMddHHmmss.0Z}' -f $latestDate.ToUniversalTime())") }
                                break
                            }
                            'cacertificate' {
                                if ($value.Count -gt 0 -and $value[0].Length -gt 0) { $outputLines.Add("$name`: $([System.Convert]::ToBase64String($value[0]))") }
                                break
                            }
                            'usercertificate' {
                                if ($value.Count -gt 0 -and $value[0].Length -gt 0) { $outputLines.Add("$name`: $([System.Convert]::ToBase64String($value[0]))") }
                                break
                            }
                            'authorityrevocationlist' {
                                # empty value — skip
                                break
                            }
                            default {
                                $joinedValues = ($value | ForEach-Object { $_.ToString() }) -join ', '
                                $outputLines.Add("$name`: $joinedValues")
                                break
                            }
                        }
                    } else {
                        $outputLines.Add("$name`: $value")
                    }
                    break
                }
            }
        } catch {
            # Skip malformed properties silently
        }
    }

    foreach ($line in $outputLines) { $StreamWriter.WriteLine($line) }
}

function Perform-ADQuery {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [hashtable]$SearchParams,

        [Parameter(Mandatory = $true)]
        [System.IO.StreamWriter]$StreamWriter,

        [Parameter(Mandatory = $true)]
        [ref]$Count,

        [Parameter(Mandatory = $false)]
        [int]$PrintingThreshold = 1000,

        [Parameter(Mandatory = $false)]
        [int]$MaxRetries = 3,

        [Parameter(Mandatory = $false)]
        [int]$PageSize = 1000,

        [Parameter(Mandatory = $false)]
        [int]$TimeoutSeconds = 300,

        [Parameter(Mandatory = $false)]
        [System.Collections.Concurrent.ConcurrentQueue[string]]$LogQueue = $null
    )

    $SearchParams = $SearchParams.Clone()
    # ResultPageSize is already set by the caller via $getAdObjectParams
    # Do not override it here - that would ignore the user's -PageSize setting

    $ignoredProps = @('CanonicalName', 'PropertyNames', 'AddedProperties', 'RemovedProperties',
        'ModifiedProperties', 'PropertyCount', 'repsTo', 'ProtectedFromAccidentalDeletion',
        'sDRightsEffective', 'modifyTimeStamp', 'Modified', 'createTimeStamp', 'Created')
    $objectClassMapping = Get-ObjectClassMapping

    $attempt = 0
    $success  = $false

    while ($attempt -lt $MaxRetries -and -not $success) {
        $attempt++
        if ($null -ne $LogQueue) { $LogQueue.Enqueue("[STATUS]Querying (attempt $attempt)...") }

        # Thread-safe queue for streaming results from runspace to main thread
        $resultQueue = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
        $errorQueue  = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
        $doneFlag    = [System.Threading.ManualResetEventSlim]::new($false)

        $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
        $rs  = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($iss)
        $rs.Open()

        $ps = [System.Management.Automation.PowerShell]::Create()
        $ps.Runspace = $rs
        [void]$ps.AddScript({
            param($SearchParams, $IgnoredProps, $ObjectClassMapping, $TimeoutSeconds, $ResultQueue, $ErrorQueue, $DoneFlag)
            try {
                Import-Module ActiveDirectory -ErrorAction Stop
                if ($SearchParams.ContainsKey('Server') -and $TimeoutSeconds -gt 0) {
                    try {
                        $sessionOpts = New-ADSessionOption -OperationTimeout ([TimeSpan]::FromSeconds($TimeoutSeconds)) -ConnectTimeout ([TimeSpan]::FromSeconds($TimeoutSeconds))
                        $SearchParams['SessionOption'] = $sessionOpts
                    } catch {}
                }

                function Local:Map-Value {
                    param($name, $value, $ocmap, $ignored)
                    if ($null -eq $value) { return $null }
                    if ($value -is [string] -and [string]::IsNullOrWhiteSpace($value)) { return $null }
                    if ($ignored -contains $name) { return $null }
                    if ($name -eq 'ntsecuritydescriptor') {
                        try {
                            $bin = $value.GetSecurityDescriptorBinaryForm()
                            if ($bin.Length -gt 0) { return "$name`: $([System.Convert]::ToBase64String($bin))" }
                        } catch {}
                        return $null
                    }
                    if ($name -eq 'objectclass') {
                        $classes = @($value)
                        $mapped = $null
                        foreach ($c in ($classes | Sort-Object -Descending)) {
                            if ($ocmap.ContainsKey($c)) { $mapped = $ocmap[$c]; break }
                        }
                        if ($mapped) { return "$name`: $mapped" }
                        return "$name`: $($classes -join ', ')"
                    }
                    if ($value -is [datetime]) { return "$name`: $($('{0:yyyyMMddHHmmss.0Z}' -f $value.ToUniversalTime()))" }
                        # Int64 Windows file times
                        $fileTimeAttrs = @('lastlogontimestamp','lastlogon','lastlogoff','pwdlastset','accountexpires','badpasswordtime','lockouttime')
                        if ($value -is [Int64] -and $fileTimeAttrs -contains $name) {
                            if ($value -gt 0 -and $value -ne [Int64]::MaxValue) {
                                return "$name`: $($('{0:yyyyMMddHHmmss.0Z}' -f [datetime]::FromFileTimeUtc($value)))"
                            }
                            return $null
                        }
                    if ($value -is [byte[]]) {
                        if ($value.Length -gt 0) { return "$name`: $([System.Convert]::ToBase64String($value))" }
                        return $null
                    }
                    if ($value -is [guid]) { return "$name`: $value" }
                    if ($value -is [Microsoft.ActiveDirectory.Management.ADPropertyValueCollection]) {
                        switch ($name) {
                            'dscorepropagatondata' {
                                $latest = $null
                                foreach ($d in $value) {
                                    if ($d -is [datetime] -and ($null -eq $latest -or $d -gt $latest)) { $latest = $d }
                                }
                                if ($null -ne $latest) { return "$name`: $(('{0:yyyyMMddHHmmss.0Z}' -f $latest.ToUniversalTime()))" }
                                return $null
                            }
                            'cacertificate'   { if ($value.Count -gt 0 -and $value[0].Length -gt 0) { return "$name`: $([System.Convert]::ToBase64String($value[0]))" }; return $null }
                            'usercertificate' { if ($value.Count -gt 0 -and $value[0].Length -gt 0) { return "$name`: $([System.Convert]::ToBase64String($value[0]))" }; return $null }
                            'authorityrevocationlist' { return $null }
                            default {
                                $joined = ($value | ForEach-Object { $_.ToString() }) -join ', '
                                return "$name`: $joined"
                            }
                        }
                    }
                    return "$name`: $value"
                }

                Get-ADObject @SearchParams | ForEach-Object {
                    $obj   = $_
                    $lines = [System.Collections.Generic.List[string]]::new()
                    $lines.Add('--------------------')
                    foreach ($prop in $obj.PSObject.Properties) {
                        try {
                            $n = $prop.Name.ToLower()
                            $v = $prop.Value
                            $line = Local:Map-Value $n $v $ObjectClassMapping $IgnoredProps
                            if ($null -ne $line) { $lines.Add($line) }
                        } catch {}
                    }
                    $ResultQueue.Enqueue([PSCustomObject]@{ DN = $obj.DistinguishedName; Lines = $lines.ToArray() })
                }
            } catch {
                $ErrorQueue.Enqueue($_.ToString())
            } finally {
                $DoneFlag.Set()
            }
        }).AddArgument($SearchParams).AddArgument($ignoredProps).AddArgument($objectClassMapping).AddArgument($TimeoutSeconds).AddArgument($resultQueue).AddArgument($errorQueue).AddArgument($doneFlag)

        [void]$ps.BeginInvoke()

        # Drain resultQueue on main thread while runspace is active
        $startTime   = [datetime]::Now
        $timedOut    = $false

        while (-not $doneFlag.IsSet) {
            $obj = $null
            $drained = $false
            while ($resultQueue.TryDequeue([ref]$obj)) {
                foreach ($line in $obj.Lines) { $StreamWriter.WriteLine($line) }
                $Count.Value++
                if ($null -ne $LogQueue) { $LogQueue.Enqueue("[$($Count.Value)] $($obj.DN)") }
                if ($Count.Value % $PrintingThreshold -eq 0) {
                    Write-Output "      [**] Queried $($Count.Value) objects so far..."
                    $StreamWriter.Flush()
                }
                if ($null -ne $LogQueue) {
                    $LogQueue.Enqueue("[COUNT]$($Count.Value)")
                }
                $startTime = [datetime]::Now  # Reset on each result — timeout is inactivity-based
                $drained = $true
            }
            if (-not $drained) { Start-Sleep -Milliseconds 200 }

            # Timeout fires only when no objects received for $TimeoutSeconds
            $elapsed = ([datetime]::Now - $startTime).TotalSeconds
            if ($elapsed -gt $TimeoutSeconds) {
                $timedOut = $true
                $ps.Stop()
                break
            }
        }

        # Drain any remaining objects after done
        $obj = $null
        while ($resultQueue.TryDequeue([ref]$obj)) {
            foreach ($line in $obj.Lines) { $StreamWriter.WriteLine($line) }
            $Count.Value++
            if ($null -ne $LogQueue) { $LogQueue.Enqueue("[$($Count.Value)] $($obj.DN)") }
            if ($null -ne $LogQueue) {
                $LogQueue.Enqueue("[COUNT]$($Count.Value)")
            }
        }

        $ps.Dispose()
        $rs.Close(); $rs.Dispose()
        $doneFlag.Dispose()

        $errMsg = $null
        $eq = $null
        if ($errorQueue.TryDequeue([ref]$eq)) { $errMsg = $eq }
        if ($timedOut) { $errMsg = "Query timed out after $TimeoutSeconds seconds" }

        if ($errMsg) {
            Write-Output "   [!] Error on attempt $attempt/$MaxRetries : $errMsg"
            if ($null -ne $LogQueue) { $LogQueue.Enqueue("[!] Attempt $attempt/$MaxRetries failed: $errMsg") }
            $StreamWriter.Flush()
            if ($attempt -lt $MaxRetries) {
                Write-Output '   [*] Retrying in 5 seconds...'
                if ($null -ne $LogQueue) { $LogQueue.Enqueue("[*] Retrying in 5s...") }
                Start-Sleep -Seconds 5
            } else {
                Write-Output '   [-] Max retries reached, throwing...'
                if ($null -ne $LogQueue) { $LogQueue.Enqueue("[-] Max retries reached, giving up.") }
                throw $errMsg
            }
        } else {
            $success = $true
            if ($null -ne $LogQueue) { $LogQueue.Enqueue("[STATUS]Running") }
        }
    }
}

function Get-TopLevelContainers {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [hashtable]$Params
    )

    try {
        $topLevelParams = $Params.Clone()
        $topLevelParams['SearchScope'] = 'OneLevel'
        $topLevelParams.Remove('LdapFilter')
        $topLevelParams.Remove('ResultPageSize')
        $topLevelParams['Filter'] = '*'

        if (-not $topLevelParams.ContainsKey('SearchBase') -or [string]::IsNullOrEmpty($topLevelParams['SearchBase'])) {
            Write-Error 'SearchBase must be pre-resolved before calling Get-TopLevelContainers'
            return $null
        }

        return Get-ADObject @topLevelParams | Where-Object { -not [string]::IsNullOrWhiteSpace($_.DistinguishedName) }
    } catch {
        Write-Error "Failed to retrieve top-level containers: $_"
        return $null
    }
}
function ConvertTo-BofHound {
    <#
    .SYNOPSIS
        Prepares RSATHound output files for BofHound ingestion.

    .DESCRIPTION
        BofHound requires files with a .log extension (hardcoded filename_pattern = "*.log")
        and Unix line endings (Windows CRLF breaks the block splitter).

        This function:
          1. Copies .log/.txt/.out files from the input directory to a staging subdirectory
          2. Renames non-.log files to .log
          3. Strips Windows CRLF line endings
          4. Skips *.run.log, *.checkpoint, *.containers, *.failed, segment files, *.acls.csv
          5. Prints the ready-to-run BofHound command

    .PARAMETER InputPath
        Directory containing RSATHound output files. Required.

    .PARAMETER StagingPath
        Where normalised .log files are staged. Defaults to <InputPath>\bofhound_staging\

    .EXAMPLE
        ConvertTo-BofHound -InputPath C:\output\domain1
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$InputPath,

        [Parameter(Mandatory = $false)]
        [string]$StagingPath
    )

    # Resolve paths
    if (-not (Test-Path $InputPath)) {
        Write-Error "[!] InputPath not found: $InputPath"
        return
    }

    $InputPath = (Resolve-Path $InputPath).Path

    if (-not $StagingPath) {
        $StagingPath = Join-Path $InputPath 'bofhound_staging'
    }

    # Create staging directory
    if (-not (Test-Path $StagingPath)) {
        New-Item -ItemType Directory -Path $StagingPath -Force | Out-Null
        Write-Output "[*] Created directory: $StagingPath"
    }

    # Collect candidate files: .log, .txt, .out — exclude *.run.log (RSATHound internal logs)
    # and exclude anything inside the staging/output directories themselves
    $candidateExtensions = @('.log', '.txt', '.out')
    $resolvedStaging = if (Test-Path $StagingPath) { (Resolve-Path $StagingPath).Path } else { $StagingPath }

    $segmentsDir = Join-Path $InputPath '_segments'

    $files = Get-ChildItem -Path $InputPath -File -Recurse | Where-Object {
        $ext  = $_.Extension.ToLower()
        $name = $_.Name

        # Skip files inside the staging directory (already staged — avoid re-ingestion on repeat runs)
        if ($_.FullName.StartsWith($resolvedStaging, [System.StringComparison]::OrdinalIgnoreCase)) { return $false }
        # Skip files inside _segments (assembled output already contains their data)
        if ($_.FullName.StartsWith($segmentsDir, [System.StringComparison]::OrdinalIgnoreCase)) { return $false }
        # Skip internal run logs
        if ($name -match '\.run\.log$') { return $false }
        # Skip checkpoint and container cache files
        if ($name -match '\.(checkpoint|containers|failed)$') { return $false }
        # Skip segment files by name pattern (defensive)
        if ($name -match '\.(range_|letter_)') { return $false }
        # Skip ACL CSV files
        if ($name -match '\.acls\.csv$') { return $false }
        # Only accepted extensions
        if ($ext -notin $candidateExtensions) { return $false }

        return $true
    }

    if ($files.Count -eq 0) {
        Write-Output "[!] No suitable output files found in: $InputPath"
        Write-Output "    Expected .log, .txt, or .out files (excluding *.run.log)"
        return
    }

    Write-Output "[*] Found $($files.Count) file(s) to stage from: $InputPath"

    $staged = 0
    $crlfFixed = 0

    foreach ($file in $files) {
        # Destination filename: always .log extension (BofHound requirement)
        $destName = [System.IO.Path]::GetFileNameWithoutExtension($file.Name) + '.log'
        $destPath = Join-Path $StagingPath $destName

        try {
            # Read raw bytes to check for CRLF
            $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
            $content = [System.Text.Encoding]::UTF8.GetString($bytes)

            if ($content.Contains("`r`n")) {
                # Strip carriage returns
                $content = $content.Replace("`r`n", "`n").Replace("`r", "`n")
                [System.IO.File]::WriteAllText($destPath, $content, [System.Text.Encoding]::UTF8)
                $crlfFixed++
                Write-Output "[+] Staged (CRLF fixed): $($file.Name) -> $destName"
            } else {
                # Copy as-is
                Copy-Item -Path $file.FullName -Destination $destPath -Force
                Write-Output "[+] Staged: $($file.Name) -> $destName"
            }
            $staged++
        } catch {
            Write-Output "[!] Failed to stage $($file.Name): $_"
        }
    }

    Write-Output ""
    Write-Output "[*] Staged $staged file(s) to: $StagingPath"
    if ($crlfFixed -gt 0) {
        Write-Output "[*] Fixed CRLF line endings in $crlfFixed file(s)"
    }

    Write-Output ""
    Write-Output "[*] Run BofHound:"
    Write-Output "    bofhound -i `"$StagingPath`" -o <output_dir>"
    Write-Output ""
    Write-Output "[*] Then import all JSON files into BloodHound CE."
}
