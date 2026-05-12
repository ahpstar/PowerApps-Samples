<#
.SYNOPSIS
    AGC Post-Configuration Script for Storage Spaces Direct (S2D).
    Menu-driven configuration system for Azure Stack HCI / Windows Server S2D clusters.

.NOTES
    Last Modified : 2026-05-12
    Collaborators : Andy Park, Skylier

.DESCRIPTION
    Self-contained menu-driven script. All configuration values (adapter
    names, intent name, storage VLANs, ATC convergence timeout) are
    hardcoded in the function defaults below. No sidecar config file.
#>

# Check for elevation
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "This script must be run as Administrator."
    exit 1
}

# Suppress the noisy "If you are running Windows PowerShell remotely, note that some
# Failover Clustering cmdlets do not work remotely..." warning emitted by the
# FailoverClusters module (auto-imported by Get-Cluster, NetworkATC cmdlets, etc.).
# Real errors still surface via Write-Host / Write-Error and -ErrorAction Stop.
$WarningPreference = 'SilentlyContinue'
Import-Module FailoverClusters -WarningAction SilentlyContinue -ErrorAction SilentlyContinue

# Resolve the DNS domain for FQDN construction.
# Prefer Win32_ComputerSystem.Domain (machine domain join) over $env:USERDNSDOMAIN
# (user session domain) — the latter is wrong when an admin from a different domain
# (e.g. RXME) is logged in to a node joined to RXOE.
$script:AgcDnsDomain = try {
    (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).Domain
} catch {
    $env:USERDNSDOMAIN
}

$script:AgcVersion = '2026-05-12.2'

# Cluster state is NOT cached in script-scoped globals - it is always queried
# live via Get-Cluster / Get-ClusterNode in each section.

#region Section Functions

function Write-AgcSectionBanner {
    <#
    .SYNOPSIS
        Standardized cyan section banner used by every Invoke-* section.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int]$Number,
        [Parameter(Mandatory)][string]$Title
    )
    Write-Host "`n========================================" -ForegroundColor Cyan
    Write-Host "SECTION $Number`: $Title" -ForegroundColor Cyan
    Write-Host "========================================`n" -ForegroundColor Cyan
}

function Get-AgcContext {
    <#
    .SYNOPSIS
        Single source of truth for cluster state. Always queries live Failover
        Cluster cmdlets — no script-scoped globals, no stale state.

    .OUTPUTS
        PSCustomObject with: Cluster, ClusterName, ClusterIP, Nodes (string[]),
        S2DEnabled (bool), QuorumType, Witness (UNC). All fields are $null /
        empty when no cluster is present.

    .NOTES
        Returns an object even when no cluster exists — callers should check
        $ctx.ClusterName (or $ctx.Cluster) before proceeding.
    #>
    [CmdletBinding()]
    param()

    $cluster = $null
    try { $cluster = Get-Cluster -ErrorAction Stop } catch { }

    if (-not $cluster) {
        return [PSCustomObject]@{
            Cluster     = $null
            ClusterName = $null
            ClusterIP   = $null
            Nodes       = @()
            S2DEnabled  = $false
            QuorumType  = $null
            Witness     = $null
        }
    }

    # Cluster IP from the core 'Cluster IP Address' resource in 'Cluster Group'
    # Omit -Cluster to avoid DNS resolution of the CNO — the CNO may only have an AAAA
    # record (IPv6 ULA) with no A record, causing remote-cluster lookups to fail even
    # though the local cluster is healthy. Script always runs on a cluster member.
    $clusterIP = $null
    try {
        $ipRes = Get-ClusterResource -ErrorAction Stop |
                 Where-Object { $_.ResourceType -eq 'IP Address' -and $_.OwnerGroup -eq 'Cluster Group' } |
                 Select-Object -First 1
        if ($ipRes) {
            $clusterIP = (Get-ClusterParameter -InputObject $ipRes -Name Address -ErrorAction SilentlyContinue).Value
        }
    } catch { }

    # Node names
    $nodes = @()
    try { $nodes = @((Get-ClusterNode -ErrorAction Stop).Name) } catch { }

    # S2D state
    $s2dEnabled = $false
    try { $s2dEnabled = ((Get-ClusterS2D -ErrorAction Stop).State -eq 'Enabled') } catch { }

    # Quorum type + file-share witness UNC (if configured)
    $quorumType = $null
    $witness    = $null
    try {
        $q = Get-ClusterQuorum -ErrorAction Stop
        $quorumType = $q.QuorumType
        if ($q.QuorumResource -and $q.QuorumResource.ResourceType.Name -match 'File Share Witness') {
            $sharePath = (Get-ClusterParameter -InputObject $q.QuorumResource -Name SharePath -ErrorAction SilentlyContinue).Value
            if ($sharePath) { $witness = $sharePath }
        }
    } catch { }

    [PSCustomObject]@{
        Cluster     = $cluster
        ClusterName = $cluster.Name
        ClusterIP   = $clusterIP
        Nodes       = $nodes
        S2DEnabled  = $s2dEnabled
        QuorumType  = $quorumType
        Witness     = $witness
    }
}

function Invoke-WinRMEnablement {
    Write-AgcSectionBanner -Number 1 -Title "WinRM Enablement"

    try {
        # Enable WinRM and PowerShell remoting (creates listeners and configures service)
        Write-Output "Enabling PSRemoting / WinRM..."
        Enable-PSRemoting -Force -ErrorAction Stop

        # Ensure WinRM service is automatic and running
        Set-Service -Name WinRM -StartupType Automatic -ErrorAction Stop
        if ((Get-Service -Name WinRM).Status -ne 'Running') {
            Start-Service -Name WinRM -ErrorAction Stop
        }

        # Ensure a default HTTP listener exists (quickconfig is idempotent)
        & winrm quickconfig -q

        # Configure firewall rules for WinRM (HTTP 5985 and HTTPS 5986)
        $rules = @(
            @{ Name = 'WINRM-HTTP-In-TCP';  DisplayName = 'Windows Remote Management (HTTP-In)';  Port = 5985 },
            @{ Name = 'WINRM-HTTPS-In-TCP'; DisplayName = 'Windows Remote Management (HTTPS-In)'; Port = 5986 }
        )

        foreach ($r in $rules) {
            if (-not (Get-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue)) {
                New-NetFirewallRule `
                    -Name $r.Name `
                    -DisplayName $r.DisplayName `
                    -Direction Inbound `
                    -Action Allow `
                    -Protocol TCP `
                    -LocalPort $r.Port `
                    -Profile Any `
                    -EdgeTraversalPolicy Allow `
                    -ErrorAction Stop
                Write-Output "Created firewall rule: $($r.DisplayName) (port $($r.Port))"
            } else {
                Write-Output "Firewall rule already exists: $($r.DisplayName)"
            }
        }

        Write-Host "`n[SUCCESS] WinRM enabled and firewall rules configured." -ForegroundColor Green
    }
    catch {
        Write-Host "`n[ERROR] Failed to enable WinRM: $($_.Exception.Message)" -ForegroundColor Red
    }
}

function Invoke-DomainJoin {
    Write-AgcSectionBanner -Number 2 -Title "Domain Join"

    $domain = "RXOE.GBL.MICROSOFT.SCLOUD"
    try {
        # Check if already domain-joined
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem
        if ($cs.PartOfDomain) {
            Write-Host "[INFO] Server is already domain-joined to: $($cs.Domain)" -ForegroundColor Yellow
        } else {
            $domainCred = Get-Credential -Message "Enter credentials for domain join" -UserName "RXOE\_DTMS-Join"
            Add-Computer -DomainName $domain -OUPath "OU=STAGE,OU=DTMS,OU=Properties,DC=RXOE,DC=GBL,DC=MICROSOFT,DC=SCLOUD" -Credential $domainCred -ErrorAction Stop
            Write-Host "`n[SUCCESS] Successfully joined domain: $domain" -ForegroundColor Green
            Write-Host "[INFO] A reboot is required to complete domain join." -ForegroundColor Yellow
        }
    } catch {
        Write-Host "`n[ERROR] Failed to join domain: $($_.Exception.Message)" -ForegroundColor Red
    }
}

function Invoke-DiskPartitioning {
    Write-AgcSectionBanner -Number 3 -Title "Disk Partitioning"

    try {
        # Get the OS Drive
        $OSPartition = Get-Partition | Where-Object { $_.DriveLetter -eq "C" }
        $OSDisk = Get-Disk | Where-Object { $_.Number -eq $OSPartition.DiskNumber }

        # Display current disk info for diagnostics
        Write-Host "=== Current Disk Information ===" -ForegroundColor Yellow
        Write-Host "OS Disk Number: $($OSDisk.Number)"
        Write-Host "OS Disk Size: $([math]::Round($OSDisk.Size/1GB, 2)) GB"
        Write-Host "Current C: Partition Size: $([math]::Round($OSPartition.Size/1GB, 2)) GB"

        # Show all partitions on the disk
        Write-Host "`n=== All Partitions on Disk $($OSDisk.Number) ===" -ForegroundColor Yellow
        $allPartitions = Get-Partition -DiskNumber $OSDisk.Number
        foreach ($p in $allPartitions) {
            $letter = if ($p.DriveLetter) { "$($p.DriveLetter):" } else { "(No letter)" }
            Write-Host "  Partition $($p.PartitionNumber): $letter - $([math]::Round($p.Size/1GB, 2)) GB - Type: $($p.Type)"
        }

        $supportedSize = Get-PartitionSupportedSize -DriveLetter "C"
        Write-Host "`nC: Min Supported Size: $([math]::Round($supportedSize.SizeMin/1GB, 2)) GB"
        Write-Host "C: Max Supported Size: $([math]::Round($supportedSize.SizeMax/1GB, 2)) GB"

        # Calculate unallocated space
        $totalPartitionSize = ($allPartitions | Measure-Object -Property Size -Sum).Sum
        $unallocated = $OSDisk.Size - $totalPartitionSize
        Write-Host "`nUnallocated space: $([math]::Round($unallocated/1GB, 2)) GB"
        Write-Host "=================================" -ForegroundColor Yellow

        # Standard target sizes
        $targetCSize = 202GB
        $targetDSize = 100GB
        $targetGSize = 40GB
        $totalRequired = $targetCSize + $targetDSize + $targetGSize

        Write-Host "`nStandard target partition sizes:"
        Write-Host "  C: (OS)     = 202 GB"
        Write-Host "  D: (Data)   = 100 GB"
        Write-Host "  G: (Geneva) = 40 GB"
        Write-Host "  Total Required: $([math]::Round($totalRequired/1GB, 2)) GB`n"

        # Remove an existing D Drive Letter assignment if it is already assigned to a partition we don't want
        $drivePartition = Get-Partition -DriveLetter D -ErrorAction SilentlyContinue
        if ($drivePartition -and $drivePartition.DiskNumber -ne $OSDisk.Number) {
            try {
                Set-Partition -DriveLetter D -NewDriveLetter X -ErrorAction Stop
                Write-Output "Drive letter D: reassigned to X: to free D:."
            } catch {
                Write-Warning "Failed to reassign D: drive letter: $($_.Exception.Message)"
            }
        }

        # Check if C: needs to be resized (shrunk or grown)
        $currentCSize = $OSPartition.Size
        $needsResize = $false

        # Use 500MB tolerance for size comparison (handles minor byte differences)
        $sizeDiff = [math]::Abs($currentCSize - $targetCSize)
        $tolerance = 500MB

        if ($sizeDiff -le $tolerance) {
            Write-Host "C: is already at target size (202 GB) - skipping resize" -ForegroundColor Green
        } elseif ($currentCSize -gt $targetCSize) {
            if ($supportedSize.SizeMin -gt $targetCSize) {
                Write-Warning "Cannot shrink C: to 202GB. Minimum supported size is $([math]::Round($supportedSize.SizeMin/1GB, 2)) GB (data exists beyond shrink point)"
                Write-Host "Consider running Disk Cleanup or moving files before shrinking." -ForegroundColor Yellow
                return
            }
            Write-Host "Shrinking C: from $([math]::Round($currentCSize/1GB, 2)) GB to 202 GB..." -ForegroundColor Yellow
            $needsResize = $true
        } elseif ($currentCSize -lt $targetCSize) {
            if ($supportedSize.SizeMax -lt $targetCSize) {
                Write-Warning "Cannot grow C: to 202GB. Maximum supported size is $([math]::Round($supportedSize.SizeMax/1GB, 2)) GB"
                return
            }
            Write-Host "Growing C: from $([math]::Round($currentCSize/1GB, 2)) GB to 202 GB..." -ForegroundColor Yellow
            $needsResize = $true
        }

        if ($needsResize) {
            Resize-Partition -DriveLetter "C" -Size $targetCSize -ErrorAction Stop
            Write-Host "C: partition resized successfully." -ForegroundColor Green
        }

        try { Set-Volume -DriveLetter "C" -FileSystemLabel "C_OS" -ErrorAction Stop } catch { }

        # Recalculate unallocated space after any resize
        $diskNumber = [int]$OSDisk.Number
        $allPartitions = Get-Partition | Where-Object { $_.DiskNumber -eq $diskNumber }
        $totalPartitionSize = ($allPartitions | Measure-Object -Property Size -Sum).Sum
        $unallocated = $OSDisk.Size - $totalPartitionSize
        Write-Host "Available unallocated space: $([math]::Round($unallocated/1GB, 2)) GB"

        # Check for existing D: partition
        $existingD = Get-Partition | Where-Object { $_.DriveLetter -eq "D" } | Select-Object -First 1

        if ($existingD) {
            Write-Host "D: partition already exists ($([math]::Round($existingD.Size/1GB, 2)) GB) - skipping creation" -ForegroundColor Green
        } else {
            if ($unallocated -lt ($targetDSize + $targetGSize)) {
                Write-Warning "Not enough unallocated space for standard layout. Need $([math]::Round(($targetDSize + $targetGSize)/1GB, 2)) GB, have $([math]::Round($unallocated/1GB, 2)) GB."
                return
            }

            Write-Host "Creating D: partition ($([math]::Round($targetDSize/1GB, 2)) GB)..." -ForegroundColor Yellow
            try {
                $newPart = New-Partition -DiskNumber $OSDisk.Number -Size $targetDSize -ErrorAction Stop
                Add-PartitionAccessPath -DiskNumber $OSDisk.Number -PartitionNumber $newPart.PartitionNumber -AccessPath "D:\" -ErrorAction Stop
                Format-Volume -DriveLetter "D" -FileSystem NTFS -NewFileSystemLabel "D_Data" -Confirm:$false -ErrorAction Stop | Out-Null
                Write-Host "D: partition created and formatted." -ForegroundColor Green
            } catch {
                Write-Warning "Failed to create D: partition: $($_.Exception.Message)"
            }
        }

        # Check for existing G: partition
        $existingG = Get-Partition | Where-Object { $_.DriveLetter -eq "G" } | Select-Object -First 1

        if ($existingG) {
            Write-Host "G: partition already exists ($([math]::Round($existingG.Size/1GB, 2)) GB) - skipping creation" -ForegroundColor Green
        } else {
            # Recalculate unallocated space after D: creation
            $allPartitions = Get-Partition | Where-Object { $_.DiskNumber -eq $diskNumber }
            $totalPartitionSize = ($allPartitions | Measure-Object -Property Size -Sum).Sum
            $unallocated = $OSDisk.Size - $totalPartitionSize

            if ($unallocated -lt $targetGSize) {
                Write-Warning "Not enough unallocated space for G: partition. Need $([math]::Round($targetGSize/1GB, 2)) GB, have $([math]::Round($unallocated/1GB, 2)) GB."
                return
            }

            Write-Host "Creating G: partition ($([math]::Round($targetGSize/1GB, 2)) GB)..." -ForegroundColor Yellow
            try {
                $newPart = New-Partition -DiskNumber $OSDisk.Number -Size $targetGSize -ErrorAction Stop
                Add-PartitionAccessPath -DiskNumber $OSDisk.Number -PartitionNumber $newPart.PartitionNumber -AccessPath "G:\" -ErrorAction Stop
                Format-Volume -DriveLetter "G" -FileSystem NTFS -NewFileSystemLabel "G_Geneva" -Confirm:$false -ErrorAction Stop | Out-Null
                Write-Host "G: partition created and formatted." -ForegroundColor Green
            } catch {
                Write-Warning "Failed to create G: partition: $($_.Exception.Message)"
            }
        }

        Write-Host "`n[SUCCESS] Disk partitioning completed." -ForegroundColor Green

        # Show final partition layout
        Write-Host "`n=== Final Partition Layout ===" -ForegroundColor Yellow
        $finalPartitions = Get-Partition | Where-Object { $_.DiskNumber -eq $diskNumber }
        foreach ($p in $finalPartitions) {
            $letter = if ($p.DriveLetter) { "$($p.DriveLetter):" } else { "(No letter)" }
            Write-Host "  Partition $($p.PartitionNumber): $letter - $([math]::Round($p.Size/1GB, 2)) GB"
        }

    } catch {
        Write-Host "`n[ERROR] Failed to configure disk partitions: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "Exception details: $($_.Exception.GetType().FullName)" -ForegroundColor Red
    }
}

function Invoke-AltirisCleanup {
    Write-AgcSectionBanner -Number 4 -Title "Altiris & WIM Cleanup"

    try {
        # Stop the Dagent process if running
        $dagentProcess = Get-Process | Where-Object { $_.ProcessName -like "*Dagent*" }
        if ($dagentProcess) {
            Stop-Process -Name $dagentProcess.ProcessName -Force
            Write-Output "Dagent process stopped."
        } else {
            Write-Output "Dagent process not found."
        }

        # Delete the Altiris folder and its contents
        $altirisPath = "C:\Altiris"
        if (Test-Path -Path $altirisPath) {
            Remove-Item -Path $altirisPath -Recurse -Force
            Write-Output "Deleted Altiris folder and its contents."
        } else {
            Write-Output "Altiris folder not found."
        }

        # Delete all .WIM files in C:\ root
        $wimFiles = Get-ChildItem -Path "C:\" -Filter "*.wim" -File
        if ($wimFiles) {
            $wimFiles | ForEach-Object { Remove-Item -Path $_.FullName -Force }
            Write-Output "Deleted all .WIM files in C:\ root."
        } else {
            Write-Output "No .WIM files found in C:\ root."
        }

        Write-Host "`n[SUCCESS] Cleanup completed successfully." -ForegroundColor Green
    } catch {
        Write-Host "`n[ERROR] Failed to complete cleanup: $($_.Exception.Message)" -ForegroundColor Red
    }
}

function Invoke-PagefileReset {
    Write-AgcSectionBanner -Number 5 -Title "Pagefile Reset"

    try {
        # Remove existing pagefile settings
        $existingPagefile = Get-CimInstance -ClassName Win32_PageFileSetting -ErrorAction SilentlyContinue
        if ($existingPagefile) {
            Remove-CimInstance -InputObject $existingPagefile -ErrorAction SilentlyContinue
            Write-Output "Removed existing pagefile settings."
        }

        # Create new pagefile with fixed size
        $null = New-CimInstance -ClassName Win32_PageFileSetting -Property @{
            Name = "C:\pagefile.sys"
            InitialSize = [UInt32]16384
            MaximumSize = [UInt32]16384
        } -ErrorAction Stop

        Write-Output "Pagefile configured: 16GB fixed size on C:"
        Get-CimInstance -ClassName Win32_PageFileSetting | Format-Table -AutoSize

        Write-Host "`n[SUCCESS] Pagefile reset completed." -ForegroundColor Green
        Write-Host "[INFO] Changes will take effect after system reboot." -ForegroundColor Yellow
    } catch {
        Write-Host "`n[ERROR] Failed to configure pagefile: $($_.Exception.Message)" -ForegroundColor Red
    }
}

function Invoke-FeatureInstallation {
    Write-AgcSectionBanner -Number 6 -Title "Feature Installation"

    try {
        Import-Module ServerManager -ErrorAction SilentlyContinue

        $features = @(
            "Hyper-V",
            "Failover-Clustering",
            "Data-Center-Bridging",
            "FS-FileServer",
            "FS-Data-Deduplication",
            "Storage-Replica",
            "NetworkATC",
            "RSAT-Clustering",
            "RSAT-Clustering-PowerShell",
            "RSAT-Hyper-V-Tools",
            "BitLocker",
            "RSAT-ADDS"
        )

        $installCount = 0
        $rebootPendingFromFeatures = $false
        foreach ($feature in $features) {
            $feat = Get-WindowsFeature -Name $feature -ErrorAction SilentlyContinue
            if (-not $feat) {
                Write-Warning "Windows Feature not found on this server: $feature"
                continue
            }

            # Skip if already installed OR install is pending a reboot.
            # Get-WindowsFeature reports Installed=$false when InstallState is
            # 'InstallPending' (installed but reboot required) - without this
            # check we would needlessly reinstall every feature in that state.
            if ($feat.Installed -or $feat.InstallState -eq 'InstallPending') {
                $stateMsg = if ($feat.InstallState -eq 'InstallPending') { 'installed (reboot pending)' } else { 'already installed' }
                Write-Output "Windows Feature $stateMsg`: $feature"
                if ($feat.InstallState -eq 'InstallPending') { $rebootPendingFromFeatures = $true }
            } else {
                Write-Output "Installing Windows Feature: $feature"
                try {
                    Install-WindowsFeature -Name $feature -IncludeManagementTools -ErrorAction Stop | Out-Null
                    $installCount++
                } catch {
                    Write-Warning "Failed to install feature $($feature): $($_.Exception.Message)"
                }
            }
        }

        if ($installCount -gt 0) {
            Write-Host "`n[SUCCESS] Installed $installCount feature(s)." -ForegroundColor Green
        } else {
            Write-Host "`n[SUCCESS] All features already installed." -ForegroundColor Green
        }

        # Check if restart is required — NetworkATC and Hyper-V require a reboot before they are active
        $rebootPending = Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"
        if ($rebootPending -or $installCount -gt 0 -or $rebootPendingFromFeatures) {
            Write-Host "`n[IMPORTANT] A reboot is required before running Section 8 (Network Configuration)." -ForegroundColor Yellow
            Write-Host "            NetworkATC will not be active until after reboot." -ForegroundColor Yellow
            $reboot = Read-Host "`nReboot now? (y/n)"
            if ($reboot -eq 'y') {
                Write-Host "Rebooting in 10 seconds..." -ForegroundColor Yellow
                Start-Sleep -Seconds 10
                Restart-Computer -Force
            } else {
                Write-Host "[WARNING] Skipping reboot. Do NOT run Section 8 until this node has been rebooted." -ForegroundColor Red
            }
        }
    } catch {
        Write-Host "`n[ERROR] Failed to install features: $($_.Exception.Message)" -ForegroundColor Red
    }
}

function Invoke-ClusterCreation {
    Write-AgcSectionBanner -Number 7 -Title "Cluster Creation (First-Time Only)"
    Write-Host "[NOTE] This section creates a NEW cluster. To add a node to an" -ForegroundColor Gray
    Write-Host "       EXISTING cluster, use menu option 13 (Add Node(s) to Existing Cluster).`n" -ForegroundColor Gray

    try {
        # Check if cluster already exists
        $existingCluster = $null
        try { $existingCluster = Get-Cluster -ErrorAction SilentlyContinue } catch { }
        if ($existingCluster) {
            Write-Host "[INFO] Already a member of cluster: $($existingCluster.Name) - skipping (Section 7 is first-time only)." -ForegroundColor Yellow
            $existingNodes = @((Get-ClusterNode).Name)
            Write-Host "Cluster nodes: $($existingNodes -join ', ')" -ForegroundColor Yellow
            return
        }

        # Prompt user for Nodes.txt location (default to user's Downloads folder)
        $defaultNodesPath = Join-Path $env:USERPROFILE 'Downloads\Nodes.txt'
        $nodesFile = Read-Host -Prompt "Enter path to Nodes.txt file [default: $defaultNodesPath]"
        if ([string]::IsNullOrWhiteSpace($nodesFile)) {
            $nodesFile = $defaultNodesPath
        }
        $nodesFile = $nodesFile.Trim('"').Trim("'")

        # Check if Nodes.txt exists and has sufficient nodes
        if (-not (Test-Path $nodesFile)) {
            Write-Host "[ERROR] Nodes.txt not found at: $nodesFile" -ForegroundColor Red
            Write-Host "Please create a Nodes.txt file with at least 2 node names (one per line)." -ForegroundColor Yellow
            Write-Host "Then run this menu option again." -ForegroundColor Yellow
            return
        }

        # Read nodes from file
        Write-Host "Reading nodes from: $nodesFile" -ForegroundColor Yellow
        $nodes = Get-Content -Path $nodesFile -ErrorAction Stop | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' -and $_ -notmatch '^#' }
        Write-Host "Found $($nodes.Count) node(s) in file: $($nodes -join ', ')" -ForegroundColor Yellow

        # Validate minimum node count
        if ($nodes.Count -lt 2) {
            Write-Host "[ERROR] Nodes.txt has only $($nodes.Count) node(s). Minimum required is 2." -ForegroundColor Red
            Write-Host "Please update $nodesFile with at least 2 node names (one per line)." -ForegroundColor Yellow
            Write-Host "Then run this menu option again." -ForegroundColor Yellow
            return
        }

        Write-Host "`n=== Cluster Node Summary ===" -ForegroundColor Yellow
        Write-Host "Total nodes to cluster: $($nodes.Count)" -ForegroundColor White
        for ($i = 0; $i -lt $nodes.Count; $i++) {
            Write-Host "  Node $($i + 1): $($nodes[$i])" -ForegroundColor White
        }
        Write-Host "============================`n" -ForegroundColor Yellow

        # Validate reachability and domain join for ALL nodes
        Write-Host "Validating all nodes..." -ForegroundColor Yellow
        $errors = @()
        $validatedNodes = @()

        foreach ($n in $nodes) {
            Write-Host "  Validating node: $n" -ForegroundColor Gray

            # Check reachability
            if (-not (Test-Connection -ComputerName $n -Count 2 -Quiet)) {
                $errors += "Node '$n' is not reachable."
                Write-Host "    [FAIL] Not reachable" -ForegroundColor Red
                continue
            }
            Write-Host "    [OK] Reachable" -ForegroundColor Green

            # Check domain membership
            try {
                $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ComputerName $n -ErrorAction Stop
                if (-not $cs.PartOfDomain) {
                    $errors += "Node '$n' is not domain joined."
                    Write-Host "    [FAIL] Not domain joined" -ForegroundColor Red
                    continue
                }
                Write-Host "    [OK] Domain joined to $($cs.Domain)" -ForegroundColor Green
            } catch {
                $errors += "Failed to query '$n': $($_.Exception.Message)"
                Write-Host "    [FAIL] Query failed: $($_.Exception.Message)" -ForegroundColor Red
                continue
            }

            $validatedNodes += $n
        }

        # Check for validation errors
        if ($errors.Count -gt 0) {
            Write-Host "`nValidation Errors:" -ForegroundColor Red
            foreach ($err in $errors) { Write-Host "  - $err" -ForegroundColor Red }
            throw "Node validation failed. Fix the above issues and retry."
        }

        if ($validatedNodes.Count -lt 2) {
            throw "Less than 2 nodes passed validation. Cannot create cluster."
        }

        Write-Host "`nAll $($validatedNodes.Count) nodes validated successfully." -ForegroundColor Green

        # Prompt user for cluster name (required) - loop until valid input
        do {
            $clusterName = Read-Host -Prompt "Enter Cluster Name (required) [example: RED01ISCL1A]"
            if ([string]::IsNullOrWhiteSpace($clusterName)) {
                Write-Host "Cluster name cannot be empty. Please enter a cluster name." -ForegroundColor Red
            }
        } while ([string]::IsNullOrWhiteSpace($clusterName))
        $clusterName = $clusterName.Trim()

        # Validate cluster name (NetBIOS limit + allowed characters)
        if ($clusterName.Length -gt 15) {
            throw "Cluster name '$clusterName' exceeds 15 characters (NetBIOS limit)."
        }
        if ($clusterName -notmatch '^[A-Za-z0-9][A-Za-z0-9\-]{0,13}[A-Za-z0-9]$') {
            throw "Cluster name '$clusterName' is invalid. Use alphanumeric characters and hyphens only."
        }

        # Prompt for Cluster Static IP
        $clusterIP = Read-Host -Prompt "Enter Cluster Static IP Address (e.g. 10.0.0.100)"
        if ([string]::IsNullOrWhiteSpace($clusterIP)) {
            throw "Cluster IP address is required."
        }
        # Basic IP validation
        try {
            [System.Net.IPAddress]::Parse($clusterIP) | Out-Null
        } catch {
            throw "Invalid IP address format: $clusterIP"
        }

        Write-Host "`n=== Cluster Creation Summary ===" -ForegroundColor Cyan
        Write-Host "Cluster Name: $clusterName" -ForegroundColor White
        Write-Host "Cluster IP:   $clusterIP" -ForegroundColor White
        Write-Host "Nodes ($($validatedNodes.Count)):    $($validatedNodes -join ', ')" -ForegroundColor White
        Write-Host "================================`n" -ForegroundColor Cyan

        # Confirmation
        $confirm = Read-Host -Prompt "Proceed with cluster creation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Host "Cluster creation cancelled by user." -ForegroundColor Yellow
            return
        }

        # Run Test-Cluster validation (optional but recommended)
        Write-Host "`nRunning cluster validation tests (Test-Cluster)..." -ForegroundColor Yellow
        Write-Host "This may take several minutes..." -ForegroundColor Gray

        try {
            $testResult = Test-Cluster -Node $validatedNodes -ErrorAction Stop
            Write-Host "Test-Cluster completed. Report: $($testResult.FullName)" -ForegroundColor Green
            Write-Host "Proceeding with cluster creation..." -ForegroundColor Gray
        } catch {
            Write-Warning "Test-Cluster failed or encountered warnings: $($_.Exception.Message)"
            $proceedAnyway = Read-Host -Prompt "Test-Cluster had issues. Proceed with cluster creation anyway? (y/n)"
            if ($proceedAnyway -ne 'y') {
                Write-Host "Cluster creation cancelled due to validation issues." -ForegroundColor Yellow
                return
            }
        }

        # Create the cluster
        Write-Host "`nCreating cluster '$clusterName' with $($validatedNodes.Count) nodes..." -ForegroundColor Yellow

        try {
            New-Cluster -Name $clusterName -Node $validatedNodes -StaticAddress $clusterIP -NoStorage -ErrorAction Stop
            Write-Host "`n[SUCCESS] Cluster '$clusterName' created successfully!" -ForegroundColor Green

            # Display cluster info — omit -Name/-Cluster to avoid DNS lookup of the CNO.
            # The CNO may only have an AAAA record with no A record registered in DNS,
            # causing Get-Cluster -Name / Get-ClusterNode -Cluster to fail even though
            # the cluster is healthy. Script always runs on a cluster member.
            Write-Host "`n=== Cluster Information ===" -ForegroundColor Cyan
            $cluster = Get-Cluster
            Write-Host "Cluster Name: $($cluster.Name)" -ForegroundColor White
            Write-Host "Cluster Domain: $($cluster.Domain)" -ForegroundColor White

            $createdNodes = Get-ClusterNode
            Write-Host "Cluster Nodes:" -ForegroundColor White
            foreach ($node in $createdNodes) {
                Write-Host "  - $($node.Name) (State: $($node.State))" -ForegroundColor White
            }
            Write-Host "===========================" -ForegroundColor Cyan

        } catch {
            throw "Failed to create cluster: $($_.Exception.Message)"
        }

    } catch {
        Write-Host "`n[ERROR] Cluster creation failed: $($_.Exception.Message)" -ForegroundColor Red
    }
}

function Invoke-NetworkConfiguration {
    Write-AgcSectionBanner -Number 8 -Title "Network Configuration"

    Write-Host "[INFO] Network configuration in progress - this may take several minutes while NetworkATC converges..." -ForegroundColor Cyan
    Write-Host "       Steps: preserve mgmt IP -> rename NICs -> create/verify intent -> wait for ATC -> restore mgmt IP -> configure vSMB IPv6 link-local`n" -ForegroundColor Gray

    try {
        $ctx = Get-AgcContext
        $clusterName = $ctx.ClusterName

        # If this node is not yet a cluster member (e.g. a new node being prepared
        # for menu 13 / Add-ClusterNode), prompt for the target cluster name so
        # NetworkATC can register the intent against the existing cluster.
        if (-not $clusterName) {
            Write-Host "[INFO] No local cluster detected on this machine." -ForegroundColor Yellow
            Write-Host "       If this is a brand-new deployment, run Section 7 (Cluster Creation) instead." -ForegroundColor Gray
            Write-Host "       If this node is being prepared to join an EXISTING cluster (menu 13)," -ForegroundColor Gray
            Write-Host "       enter the existing cluster's name below." -ForegroundColor Gray
            $clusterName = Read-Host -Prompt "Enter target cluster name (or leave blank to cancel)"
            if ([string]::IsNullOrWhiteSpace($clusterName)) {
                Write-Host "[INFO] Cancelled - no cluster name provided." -ForegroundColor Yellow
                return
            }
            $clusterName = $clusterName.Trim()
        }

        Write-Output "Configuring network for cluster: $clusterName"
        Set-S2DNetworkConfiguration -ClusterName $clusterName

        Write-Host "`n[SUCCESS] Network configuration completed." -ForegroundColor Green
    } catch {
        Write-Host "`n[ERROR] Network configuration failed: $($_.Exception.Message)" -ForegroundColor Red
    }
}

function Invoke-S2DValidation {
    Write-AgcSectionBanner -Number 10 -Title "Storage Spaces Direct Validation"

    Write-Host "Running S2D readiness validation tests..." -ForegroundColor Yellow
    Write-Host "This may take 5-10 minutes. Please wait...`n" -ForegroundColor Gray

    try {
        $ctx = Get-AgcContext
        if (-not $ctx.ClusterName) {
            Write-Host "[ERROR] No local cluster detected. Run Section 7 first." -ForegroundColor Red
            return
        }

        Write-Host "Validating cluster: $($ctx.ClusterName)" -ForegroundColor Cyan
        Write-Host "Nodes: $($ctx.Nodes -join ', ')" -ForegroundColor Cyan

        # Resolve DNS domain — prefer script-level variable; fall back to live CIM query.
        # This makes the fe80:: check resilient even if $script:AgcDnsDomain was not set
        # (e.g. older share copy missing the top-of-script block).
        $effectiveDomain = if ($script:AgcDnsDomain) { $script:AgcDnsDomain } else {
            try { (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).Domain } catch { $env:USERDNSDOMAIN }
        }
        Write-Host "DNS domain for FQDN construction: $effectiveDomain" -ForegroundColor Gray

        # Storage transport sanity: print fe80:: address on each vSMB vNIC across all nodes.
        Write-Host "`nIPv6 link-local addresses on vSMB vNICs:" -ForegroundColor Yellow
        foreach ($n in $ctx.Nodes) {
            $target = if ($effectiveDomain -and $n -notlike '*.*') { "$n.$effectiveDomain" } else { $n }
            try {
                $addrs = Invoke-Command -ComputerName $target -ScriptBlock {
                    Get-NetAdapter | Where-Object { $_.Name -like 'vSMB(*' } | ForEach-Object {
                        $a = Get-NetIPAddress -InterfaceAlias $_.Name -AddressFamily IPv6 -ErrorAction SilentlyContinue |
                             Where-Object { $_.IPAddress -like 'fe80::*' } | Select-Object -First 1
                        [PSCustomObject]@{ Adapter = $_.Name; LinkLocal = if ($a) { $a.IPAddress } else { '<none>' } }
                    }
                } -ErrorAction Stop
                foreach ($a in $addrs) {
                    $color = if ($a.LinkLocal -eq '<none>') { 'Red' } else { 'Green' }
                    Write-Host ("  {0,-20} {1,-30} {2}" -f $n, $a.Adapter, $a.LinkLocal) -ForegroundColor $color
                }
            } catch {
                Write-Host ("  {0,-20} <query failed: {1}>" -f $n, $_.Exception.Message) -ForegroundColor Red
            }
        }

        # Document expected warnings so operators are not surprised by Test-Cluster output.
        Write-Host "`n[INFO] The following Test-Cluster warnings are EXPECTED for this configuration:" -ForegroundColor Cyan
        Write-Host "  - 'Not reachable by only pair of interfaces'" -ForegroundColor Gray
        Write-Host "      2-node converged networking has one logical storage path. Non-blocking." -ForegroundColor DarkGray
        Write-Host "  - 'vSMB does not have address with subnet 10.x.x.x/xx'" -ForegroundColor Gray
        Write-Host "      IPv4 disabled on vSMB by design. Storage uses fe80:: only. Non-blocking." -ForegroundColor DarkGray
        Write-Host "  - 'vManagement does not have address with subnet fde4:.../64'" -ForegroundColor Gray
        Write-Host "      That ULA is assigned to the CNO object, not the vNIC. Non-blocking." -ForegroundColor DarkGray
        Write-Host "  - 'DHCP status differs from Cluster Network'" -ForegroundColor Gray
        Write-Host "      Cosmetic: static IP on vNIC vs stale DHCP flag on cluster network object. Non-blocking." -ForegroundColor DarkGray
        Write-Host "  - 'Inconsistent RDMA configuration'" -ForegroundColor Gray
        Write-Host "      RDMA over virtual switch requires SR-IOV hardware. Non-blocking if not SR-IOV." -ForegroundColor DarkGray
        Write-Host "  Any FAILURE (not warning) must be resolved before proceeding to Section 11.`n" -ForegroundColor Yellow

        # Run S2D-specific validation tests
        Write-Host "Running Test-Cluster with S2D-specific tests..." -ForegroundColor Yellow
        $testResult = Test-Cluster -Node $ctx.Nodes -Include "Storage Spaces Direct", "Inventory", "Network", "System Configuration" -ErrorAction Stop

        Write-Host "`n[SUCCESS] Validation completed." -ForegroundColor Green
        Write-Host "Validation report: $($testResult.FullName)" -ForegroundColor White

        # Prompt to review results
        Write-Host "`nPlease review the validation report for any warnings or failures." -ForegroundColor Yellow
        $proceed = Read-Host "Did validation pass without critical errors? (y/n)"

        if ($proceed -eq 'y') {
            Write-Host "[INFO] Ready to proceed with S2D setup (Section 11)." -ForegroundColor Green
        } else {
            Write-Host "[WARNING] Review and fix validation issues before enabling S2D." -ForegroundColor Yellow
        }

    } catch {
        Write-Host "`n[ERROR] S2D validation failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Warning "Fix validation errors before proceeding to S2D enablement."
    }
}

function Invoke-S2DSetup {
    Write-AgcSectionBanner -Number 11 -Title "Storage Spaces Direct Setup"

    try {
        $ctx = Get-AgcContext
        if (-not $ctx.ClusterName) {
            Write-Host "[ERROR] No local cluster detected. Run Section 7 first." -ForegroundColor Red
            return
        }

        # Resolve DNS domain for FQDN construction in remote checks.
        $effectiveDomain = if ($script:AgcDnsDomain) { $script:AgcDnsDomain } else {
            try { (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).Domain } catch { $env:USERDNSDOMAIN }
        }

        # Pre-check: Verify eligible disks on ALL cluster nodes.
        # A local-only check would pass even when a remote node has no reachable disks
        # (broken storage network, NS204i quirk, etc.), causing Enable-ClusterS2D to
        # time out waiting for the remote node's disks.
        Write-Host "Checking eligible disks on all cluster nodes..." -ForegroundColor Yellow
        $nodeCheckFailed = $false
        foreach ($n in $ctx.Nodes) {
            $fqdn = if ($effectiveDomain -and $n -notlike '*.*') { "$n.$effectiveDomain" } else { $n }
            try {
                $remoteDisks = Invoke-Command -ComputerName $fqdn -ScriptBlock {
                    @(Get-PhysicalDisk | Where-Object { $_.CanPool -eq $true })
                } -ErrorAction Stop
                if ($remoteDisks.Count -eq 0) {
                    Write-Host "[ERROR] Node '$n' has no eligible disks for S2D." -ForegroundColor Red
                    Write-Host "        Diagnose with: Invoke-Command -ComputerName $fqdn -ScriptBlock { Get-PhysicalDisk | Select-Object FriendlyName, BusType, CanPool, CannotPoolReason }" -ForegroundColor Yellow
                    $nodeCheckFailed = $true
                } else {
                    Write-Host "[OK] Node '$n' has $($remoteDisks.Count) eligible disk(s)." -ForegroundColor Green
                    $remoteDisks | Format-Table FriendlyName, BusType, MediaType, @{N='Size(GB)';E={[math]::Round($_.Size/1GB,2)}} -AutoSize
                }
            } catch {
                Write-Host "[ERROR] Cannot reach '$n' to check disks: $($_.Exception.Message)" -ForegroundColor Red
                $nodeCheckFailed = $true
            }
        }
        if ($nodeCheckFailed) {
            Write-Host "[ERROR] Not all nodes are ready for S2D. Fix the above issues before proceeding." -ForegroundColor Red
            return
        }

        # Pre-check: Verify vSMB adapters on all nodes have fe80:: and IPv4 is disabled.
        # Skipped when S2D is already enabled — storage is clearly working if S2D is healthy.
        # If ATC reconverged (e.g. from an unconditional Set-NetIntent), IPv4 may have been
        # re-enabled on vSMB adapters, breaking the fe80::-only storage transport.
        $storageNetBroken = $false
        if (-not $ctx.S2DEnabled) {
            Write-Host "Verifying storage network on all nodes..." -ForegroundColor Yellow
            foreach ($n in $ctx.Nodes) {
                $fqdn = if ($effectiveDomain -and $n -notlike '*.*') { "$n.$effectiveDomain" } else { $n }
                try {
                    $storageCheck = Invoke-Command -ComputerName $fqdn -ScriptBlock {
                        $vsmb = Get-NetAdapter | Where-Object { $_.Name -like 'vSMB(*' }
                        foreach ($a in $vsmb) {
                            $hasIPv4 = (Get-NetAdapterBinding -Name $a.Name -ComponentID ms_tcpip -ErrorAction SilentlyContinue).Enabled
                            $fe80    = Get-NetIPAddress -InterfaceAlias $a.Name -AddressFamily IPv6 -ErrorAction SilentlyContinue |
                                       Where-Object { $_.IPAddress -like 'fe80::*' -and $_.AddressState -eq 'Preferred' }
                            [PSCustomObject]@{ Adapter=$a.Name; IPv4Enabled=$hasIPv4; HasFe80=($null -ne $fe80) }
                        }
                    } -ErrorAction Stop
                    foreach ($r in $storageCheck) {
                        if ($r.IPv4Enabled -or -not $r.HasFe80) {
                            Write-Host "[WARN] $n/$($r.Adapter): IPv4Enabled=$($r.IPv4Enabled) HasFe80=$($r.HasFe80)" -ForegroundColor Yellow
                            $storageNetBroken = $true
                        } else {
                            Write-Host "[OK]   $n/$($r.Adapter): IPv4 disabled, fe80 present" -ForegroundColor Green
                        }
                    }
                } catch {
                    Write-Host "[ERROR] Cannot check storage network on '$n': $($_.Exception.Message)" -ForegroundColor Red
                    $storageNetBroken = $true
                }
            }
            if ($storageNetBroken) {
                Write-Host "[WARN] Storage network issues detected. S2D may fail to claim disks on affected nodes." -ForegroundColor Yellow
                Write-Host "       Re-run Section 8 (Network Configuration) on affected nodes, or fix manually." -ForegroundColor Yellow
                $proceed = Read-Host "Proceed with S2D anyway? (y/n)"
                if ($proceed -ne 'y') {
                    Write-Host "[INFO] Cancelled. Fix storage network first." -ForegroundColor Yellow
                    return
                }
            }
        }

        # Pre-check: Skip if S2D is already enabled
        if ($ctx.S2DEnabled) {
            Write-Host "[INFO] S2D is already enabled - skipping." -ForegroundColor Yellow
        } else {
            # Enable S2D on the cluster
            Write-Output "Enabling Storage Spaces Direct..."
            Enable-ClusterS2D -Verbose -Confirm:$false -ErrorAction Stop
            Write-Host "`n[SUCCESS] Storage Spaces Direct enabled." -ForegroundColor Green
        }

        # Determine pool name and create CSV volume (idempotent — skip if already exists)
        $poolName = "S2D on $($ctx.ClusterName)"

        $existingVol = Get-VirtualDisk -FriendlyName "Volume1" -ErrorAction SilentlyContinue
        if ($existingVol) {
            Write-Host "[INFO] Volume1 already exists (Health: $($existingVol.HealthStatus)) - skipping creation." -ForegroundColor Yellow
        } else {
            Write-Output "Creating Cluster Shared Volume on storage pool: $poolName"
            New-Volume -StoragePoolFriendlyName $poolName -FriendlyName "Volume1" -FileSystem CSVFS_ReFS -UseMaximumSize -ErrorAction Stop
            Write-Host "[SUCCESS] Volume1 created on pool '$poolName'." -ForegroundColor Green
        }

        Write-Host "`n[SUCCESS] Storage Spaces Direct setup completed." -ForegroundColor Green

    } catch {
        Write-Host "`n[ERROR] Failed to enable S2D or create CSV: $($_.Exception.Message)" -ForegroundColor Red
        Write-Warning "Ensure cluster is online and all nodes are available."
    }
}

function Invoke-WitnessConfiguration {
    Write-AgcSectionBanner -Number 9 -Title "Cluster Witness Configuration"

    # Determine cluster name
    $ctx = Get-AgcContext
    if (-not $ctx.ClusterName) {
        Write-Host "[ERROR] No local cluster detected. Run Section 7 first." -ForegroundColor Red
        return
    }
    $clusterName = $ctx.ClusterName

    Write-Host "Cluster detected: $clusterName" -ForegroundColor Cyan

    $witnessServer = Read-Host "Enter the witness server hostname or IP (e.g. CYS06ISP09C)"
    if ([string]::IsNullOrWhiteSpace($witnessServer)) {
        Write-Host "[ERROR] Witness server name cannot be empty." -ForegroundColor Red
        return
    }

    $shareName  = "$clusterName-witness"
    $sharePath  = "C:\ClusterWitness\$clusterName"
    $uncPath    = "\\$witnessServer\$shareName"
    $clusterAccount = "$env:USERDOMAIN\$clusterName`$"
    # Resolve witness server to FQDN — WinRM short-name resolution fails in air-gap
    # environments where DNS only registers fully-qualified records.
    $witnessTarget = if ($script:AgcDnsDomain -and $witnessServer -notlike '*.*') {
        "$witnessServer.$script:AgcDnsDomain"
    } else { $witnessServer }

    Write-Host "`nWitness share will be created at: $uncPath" -ForegroundColor Yellow
    Write-Host "Cluster account granted access : $clusterAccount" -ForegroundColor Yellow

    # Resolve the cluster account SID locally (this node can reach the DC).
    # We pass the SID string into Invoke-Command so the witness server never needs
    # to do a name->SID lookup — avoiding Win32 error 1332 when the witness server
    # has limited DC visibility.
    Write-Host "`n[INFO] Resolving cluster account SID locally..." -ForegroundColor Cyan
    try {
        $ntAccount = New-Object System.Security.Principal.NTAccount($clusterAccount)
        $clusterSid = $ntAccount.Translate([System.Security.Principal.SecurityIdentifier]).Value
        Write-Host "  Resolved SID: $clusterSid" -ForegroundColor Gray
    } catch {
        Write-Host "[ERROR] Cannot resolve '$clusterAccount' to a SID: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "       Ensure this node has DC connectivity and the cluster computer account exists in AD." -ForegroundColor Yellow
        return
    }

    # Create share directory and SMB share on the witness server
    Write-Host "`n[INFO] Creating witness directory and share on $witnessServer..." -ForegroundColor Cyan
    try {
        Invoke-Command -ComputerName $witnessTarget -ScriptBlock {
            param($path, $name, $sid)
            New-Item -Path $path -ItemType Directory -Force | Out-Null
            # Remove existing share if present to avoid conflicts
            if (Get-SmbShare -Name $name -ErrorAction SilentlyContinue) {
                Remove-SmbShare -Name $name -Force -Confirm:$false
            }
            # Create share with Everyone — avoids any name->SID lookup on this server.
            # NTFS ACL below (set by SID, not name) controls actual access.
            New-SmbShare -Name $name -Path $path -FullAccess "Everyone" -ErrorAction Stop

            # Set NTFS ACL using the pre-resolved SID so no DC lookup is needed here.
            $acl = Get-Acl -Path $path
            $principal = New-Object System.Security.Principal.SecurityIdentifier($sid)
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $principal,
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
                 [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
                [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Allow
            )
            $acl.SetAccessRule($rule)
            Set-Acl -Path $path -AclObject $acl

            Write-Host "[INFO] Share '$name' created at '$path' on $(hostname)" -ForegroundColor Green
            Write-Host "[INFO] NTFS Full Control granted to SID $sid" -ForegroundColor Green
        } -ArgumentList $sharePath, $shareName, $clusterSid -ErrorAction Stop
    } catch {
        Write-Host "[ERROR] Failed to create witness share on $witnessServer`: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "       Ensure PSRemoting is enabled on $witnessServer and you have admin rights." -ForegroundColor Yellow
        return
    }

    # Configure cluster quorum to use the file share witness
    Write-Host "`n[INFO] Configuring cluster quorum to use file share witness..." -ForegroundColor Cyan
    try {
        Set-ClusterQuorum -FileShareWitness $uncPath -ErrorAction Stop
        Write-Host "[SUCCESS] Cluster quorum configured with file share witness: $uncPath" -ForegroundColor Green
    } catch {
        Write-Host "[ERROR] Failed to set cluster quorum: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    # Verify
    Write-Host "`n[INFO] Verifying quorum configuration..." -ForegroundColor Cyan
    $quorum = Get-ClusterQuorum
    Write-Host "  Cluster      : $($quorum.Cluster)" -ForegroundColor White
    Write-Host "  QuorumType   : $($quorum.QuorumType)" -ForegroundColor White
    Write-Host "  QuorumResource: $($quorum.QuorumResource)" -ForegroundColor White

    # WS2019/2022 reports QuorumType as "Majority" (not "FileShareMajority") when a file share witness
    # is active — check QuorumResource instead of QuorumType for a reliable witness confirmation.
    if ($quorum.QuorumType -match "FileShare" -or $quorum.QuorumResource -match "File Share") {
        Write-Host "`n[SUCCESS] Witness configuration complete. QuorumType is $($quorum.QuorumType)." -ForegroundColor Green
    } else {
        Write-Host "`n[WARN] QuorumType is '$($quorum.QuorumType)' - verify this is correct for your environment." -ForegroundColor Yellow
    }
}

function Invoke-Finalization {
    Write-AgcSectionBanner -Number 12 -Title "Finalization"

    # Summary of configured items
    Write-Host "=== Configuration Summary ===" -ForegroundColor Yellow

    $ctx = Get-AgcContext
    if ($ctx.Cluster) {
        Write-Host "  Cluster Name : $($ctx.ClusterName)" -ForegroundColor White
        Write-Host "  Cluster IP   : $($ctx.ClusterIP)" -ForegroundColor White
        Write-Host "  Cluster Nodes: $($ctx.Nodes -join ', ')" -ForegroundColor White
        Write-Host "  S2D Enabled  : $($ctx.S2DEnabled)" -ForegroundColor White
        Write-Host "  Quorum Type  : $($ctx.QuorumType)" -ForegroundColor White
        if ($ctx.Witness) {
            Write-Host "  Witness      : $($ctx.Witness)" -ForegroundColor White
        }
    } else {
        Write-Host "  Cluster      : Not detected" -ForegroundColor Gray
    }

    # S2D / Storage Pool
    $pool = Get-StoragePool | Where-Object { $_.IsPrimordial -eq $false } | Select-Object -First 1
    if ($pool) {
        Write-Host "  Storage Pool : $($pool.FriendlyName) ($($pool.HealthStatus))" -ForegroundColor White
    }

    # Domain
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    if ($cs) {
        Write-Host "  Domain       : $($cs.Domain)" -ForegroundColor White
    }

    Write-Host "=============================" -ForegroundColor Yellow

    $reboot = Read-Host "`nWould you like to reboot now? (y/n)"
    if ($reboot -eq 'y') {
        Write-Host "Rebooting in 10 seconds..." -ForegroundColor Yellow
        Start-Sleep -Seconds 10
        Restart-Computer -Force
    }
}

#endregion

#region Network Configuration Function (supporting function for Section 8)

function Set-S2DNetworkConfiguration {
    [CmdletBinding()]
    param(
        [string]$ClusterName            = 'S2DCluster',
        [string[]]$AdapterNames         = @('ADMIN1','ADMIN2'),
        [int]$AtcConvergeTimeoutSec     = 600,
        [string]$ConfiguredIntentName   = 'ConvergedIntent',
        [int[]]$StorageVlans            = @(0,0),
        [switch]$SkipRename
    )

    # Warn if storage VLANs are still the untagged default — this is a common silent misconfiguration
    # that puts storage on the wrong L2 domain and causes Enable-ClusterS2D disk-claiming failures.
    if (($StorageVlans -join ',') -eq '0,0') {
        Write-Host "[WARN ] StorageVlans is @(0,0) (untagged). Confirm untagged storage is correct for your switch config." -ForegroundColor Yellow
    }

    # 1. Pre-flight: NetworkATC must be ready (service running + cmdlets loaded post-reboot)
    $svc = Get-Service -Name NetworkATC -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -ne 'Running' -or -not (Get-Command Add-NetIntent -ErrorAction SilentlyContinue)) {
        throw "NetworkATC unavailable. Complete Section 6 and reboot, then re-run Section 8."
    }

    # 2. Preserve current management IPv4 (adapter that owns the default gateway).
    #    Fallback for gatewayless management networks: lowest interface-index physical
    #    adapter with a non-APIPA IPv4 address (excludes vSMB virtual adapters).
    $mgmt = Get-NetIPConfiguration -ErrorAction SilentlyContinue |
            Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1
    if (-not $mgmt) {
        $mgmt = Get-NetIPConfiguration -ErrorAction SilentlyContinue |
                Where-Object {
                    $_.IPv4Address -and
                    ($_.IPv4Address | Where-Object { $_.IPAddress -notlike '169.254.*' }) -and
                    $_.InterfaceAlias -notlike 'vSMB(*' -and
                    $_.InterfaceAlias -notlike 'vManagement(*'
                } |
                Sort-Object InterfaceIndex |
                Select-Object -First 1
    }
    $preservedIP  = if ($mgmt) { ($mgmt.IPv4Address | Select-Object -First 1).IPAddress } else { $null }
    $preservedPfx = if ($mgmt) { ($mgmt.IPv4Address | Select-Object -First 1).PrefixLength } else { $null }
    $preservedGW  = if ($mgmt) { $mgmt.IPv4DefaultGateway.NextHop } else { $null }
    $preservedDNS = if ($mgmt) { (Get-DnsClientServerAddress -InterfaceIndex $mgmt.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses } else { $null }
    if ($preservedIP) { Write-Host "[INFO ] Preserved mgmt IP $preservedIP/$preservedPfx GW=$preservedGW" }

    # 3. Rename first two physical NICs to ADMIN1/ADMIN2 (sorted by MAC for determinism)
    if (-not $SkipRename) {
        $phys = Get-NetAdapter -Physical -ErrorAction SilentlyContinue |
                Where-Object { $_.Status -ne 'Disabled' } | Sort-Object MacAddress
        if ($phys.Count -lt 2) { throw "Less than 2 usable physical adapters detected." }
        for ($i = 0; $i -lt 2; $i++) {
            if ($phys[$i].Name -ne $AdapterNames[$i]) {
                Write-Host "[INFO ] Renaming '$($phys[$i].Name)' -> '$($AdapterNames[$i])'"
                Rename-NetAdapter -Name $phys[$i].Name -NewName $AdapterNames[$i] -ErrorAction Stop
            }
        }
    }

    # 4. Create converged intent (idempotent — ATC stores IntentName in lowercase, so use -ieq).
    #    -ClusterName is only valid when this node is already a member of that cluster
    #    (ATC writes the intent to the cluster DB). For prep-before-add (menu 13), apply
    #    the intent LOCALLY; ATC reconciles cluster-wide once the node joins.
    $isMember = $false
    try {
        $localCluster = Get-Cluster -ErrorAction Stop
        if ($localCluster -and $localCluster.Name -ieq $ClusterName) { $isMember = $true }
    } catch { }

    $existing = Get-NetIntent -ErrorAction SilentlyContinue |
                Where-Object { $_.IntentName -ieq $ConfiguredIntentName } | Select-Object -First 1
    if ($existing) {
        Write-Host "[INFO ] Intent '$($existing.IntentName)' already exists - skipping Add-NetIntent."
    } else {
        if ($isMember) {
            Write-Host "[INFO ] Creating cluster-scoped intent '$ConfiguredIntentName' on cluster '$ClusterName'"
            Add-NetIntent -Name $ConfiguredIntentName -ClusterName $ClusterName -Management -Compute -Storage `
                          -AdapterName $AdapterNames -ErrorAction Stop
        } else {
            Write-Host "[INFO ] Node is not a member of cluster '$ClusterName' - applying intent LOCALLY"
            Write-Host "        (ATC will reconcile cluster-wide after this node joins via menu 13)"
            Add-NetIntent -Name $ConfiguredIntentName -Management -Compute -Storage `
                          -AdapterName $AdapterNames -ErrorAction Stop
        }

        # 5. Apply storage overrides (disable auto-IP, set storage VLANs).
        #    Only applied when creating the intent for the first time — calling
        #    Set-NetIntent on an existing intent tells ATC to re-provision, tearing
        #    down and rebuilding vSMB adapters (re-enables IPv4, drops storage network).
        $intentName = $ConfiguredIntentName.ToLower()
        $o = New-NetIntentStorageOverrides
        $o.EnableAutomaticIPGeneration = $false
        Set-NetIntent -Name $intentName -StorageOverrides $o -StorageVlans $StorageVlans -ErrorAction Stop
        Write-Host "[INFO ] Storage overrides applied to '$intentName' (StorageVlans=$($StorageVlans -join ','))"
    }

    # 6. Wait for ATC convergence (Completed + Success on all components)
    Write-Host "[INFO ] Waiting up to $AtcConvergeTimeoutSec sec for ATC to converge..."
    $deadline = (Get-Date).AddSeconds($AtcConvergeTimeoutSec)
    do {
        Start-Sleep -Seconds 5
        $s = Get-NetIntentStatus -ErrorAction SilentlyContinue
        if (-not $s) { continue }   # null return = ATC not ready yet, keep waiting
        $pending = $s | Where-Object { $_.ProvisioningStatus -ne 'Completed' -or $_.ConfigurationStatus -ne 'Success' }
        if (-not $pending) { Write-Host "[INFO ] ATC convergence complete."; break }
    } while ((Get-Date) -lt $deadline)
    if ($pending) { Write-Host "[WARN ] ATC did not fully converge within timeout - validate manually." -ForegroundColor Yellow }

    # 7. Reapply preserved mgmt IP to ATC's vManagement vNIC (or legacy "vEthernet (Management)")
    if ($preservedIP) {
        $mgAlias = (Get-NetAdapter | Where-Object { $_.Name -like 'vManagement(*' } |
                    Select-Object -First 1 -ExpandProperty Name)
        if (-not $mgAlias) { $mgAlias = 'vEthernet (Management)' }
        if (-not (Get-NetIPAddress -InterfaceAlias $mgAlias -IPAddress $preservedIP -ErrorAction SilentlyContinue)) {
            Get-NetIPAddress -InterfaceAlias $mgAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
            if ($preservedGW) {
                Remove-NetRoute -DestinationPrefix '0.0.0.0/0' -NextHop $preservedGW -Confirm:$false -ErrorAction SilentlyContinue
            }
            New-NetIPAddress -InterfaceAlias $mgAlias -IPAddress $preservedIP -PrefixLength $preservedPfx `
                             -DefaultGateway $preservedGW -ErrorAction Stop | Out-Null
            if ($preservedDNS) { Set-DnsClientServerAddress -InterfaceAlias $mgAlias -ServerAddresses $preservedDNS -ErrorAction SilentlyContinue }
            Write-Host "[INFO ] Restored $preservedIP/$preservedPfx to $mgAlias"
        }
    }

    # 8. Configure vSMB vNICs for IPv6 link-local storage transport.
    #    Per team standard: storage uses IPv6 link-local (fe80::/64) only.
    #    - Enable IPv6 binding (ms_tcpip6) so SMB Direct/Multichannel can discover peers.
    #    - Disable IPv4 binding (ms_tcpip) so the OS stops sending DHCP DISCOVER on storage NICs
    #      (kills the APIPA / DHCP-timeout failure mode entirely).
    #    - Verify each vSMB vNIC has a usable fe80:: address before declaring success.
    $vSmb = Get-NetAdapter | Where-Object { $_.Name -like 'vSMB(*' }
    if (-not $vSmb) {
        Write-Host "[WARN ] No vSMB vNICs found - ATC may not have converged yet." -ForegroundColor Yellow
    } else {
        foreach ($nic in $vSmb) {
            Write-Host "[INFO ] Configuring IPv6 link-local on '$($nic.Name)'"
            try {
                Enable-NetAdapterBinding  -Name $nic.Name -ComponentID ms_tcpip6 -ErrorAction Stop
                Disable-NetAdapterBinding -Name $nic.Name -ComponentID ms_tcpip  -ErrorAction Stop
            } catch {
                Write-Host "[WARN ] Binding change failed on '$($nic.Name)': $($_.Exception.Message)" -ForegroundColor Yellow
            }
            # Enable RDMA on vSMB vNIC for SMB Direct (requires SR-IOV-capable hardware).
            # Enable-NetAdapterRdma fails gracefully on non-RDMA hardware — non-blocking.
            try {
                Enable-NetAdapterRdma -Name $nic.Name -ErrorAction Stop
                Write-Host "[INFO ]   RDMA enabled on '$($nic.Name)'." -ForegroundColor Green
            } catch {
                Write-Host "[INFO ]   RDMA not available on '$($nic.Name)' — non-SR-IOV hardware (non-blocking)." -ForegroundColor Gray
            }
            # Wait briefly for fe80:: to appear (DAD typically <2s)
            $deadline = (Get-Date).AddSeconds(15); $ll = $null
            do {
                $ll = Get-NetIPAddress -InterfaceAlias $nic.Name -AddressFamily IPv6 -ErrorAction SilentlyContinue |
                      Where-Object { $_.IPAddress -like 'fe80::*' -and $_.AddressState -eq 'Preferred' } |
                      Select-Object -First 1
                if ($ll) { break }
                Start-Sleep -Milliseconds 500
            } while ((Get-Date) -lt $deadline)
            if ($ll) {
                Write-Host "[INFO ]   fe80 address: $($ll.IPAddress)" -ForegroundColor Green
            } else {
                Write-Host "[WARN ]   No preferred fe80:: address on '$($nic.Name)' - check IPv6 binding." -ForegroundColor Yellow
            }
        }
    }

    # 9. Cluster housekeeping — only when this node is already a cluster member.
    #    NetworkATC replaces physical NICs with vSwitch uplinks, which causes two
    #    known side-effects that must be repaired automatically:
    #
    #    (a) Failover Clustering auto-names the new network using the adapter's
    #        description string. Find the management network via the Cluster IP Address
    #        resource's Network parameter — safer than position-based [0] which risks
    #        renaming a storage network if ordering is unexpected.
    #
    #    (b) The 'Cluster IP Address' resource loses its network binding and goes to
    #        Failed state. Bring it Online so the CNO re-registers its A record in DNS
    #        and Add-ClusterNode / cluster management tools work normally.
    if ($isMember) {
        # (a) Find the management network by looking at where the Cluster IP resource lives.
        $mgmtNet = $null
        $ipResForRename = Get-ClusterResource -ErrorAction SilentlyContinue |
                          Where-Object { $_.ResourceType -eq 'IP Address' -and $_.OwnerGroup -eq 'Cluster Group' } |
                          Select-Object -First 1
        if ($ipResForRename) {
            $boundNetName = (Get-ClusterParameter -InputObject $ipResForRename -Name Network -ErrorAction SilentlyContinue).Value
            if ($boundNetName) {
                $mgmtNet = Get-ClusterNetwork -Name $boundNetName -ErrorAction SilentlyContinue
            }
        }
        if (-not $mgmtNet) {
            $mgmtNet = @(Get-ClusterNetwork -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Up' })[0]
        }
        if ($mgmtNet -and $mgmtNet.Name -ne 'Management') {
            Write-Host "[INFO ] Renaming cluster network '$($mgmtNet.Name)' -> 'Management'"
            $mgmtNet.Name = 'Management'
        }

        # (b) Bring Cluster IP Address resource Online if it fell to Failed
        $ipRes = Get-ClusterResource -ErrorAction SilentlyContinue |
                 Where-Object { $_.ResourceType -eq 'IP Address' -and $_.OwnerGroup -eq 'Cluster Group' } |
                 Select-Object -First 1
        if ($ipRes -and $ipRes.State -eq 'Failed') {
            Write-Host "[INFO ] Cluster IP Address resource is Failed - bringing Online..."
            try {
                # Renaming the cluster network does NOT auto-update the Network parameter
                # stored in the IP Address resource. Update it explicitly so the resource
                # can locate its network binding after the rename in step (a).
                $currentNet = (Get-ClusterParameter -InputObject $ipRes -Name Network -ErrorAction SilentlyContinue).Value
                if ($currentNet -ne 'Management') {
                    Write-Host "[INFO ]   Updating IP resource Network parameter: '$currentNet' -> 'Management'"
                    Set-ClusterParameter -InputObject $ipRes -Name Network -Value 'Management' -ErrorAction Stop
                }
                Start-ClusterResource -InputObject $ipRes -ErrorAction Stop | Out-Null
                $deadline = (Get-Date).AddSeconds(30)
                do {
                    Start-Sleep -Seconds 2
                    $ipRes = Get-ClusterResource $ipRes.Name -ErrorAction SilentlyContinue
                } while ($ipRes.State -ne 'Online' -and (Get-Date) -lt $deadline)
                if ($ipRes.State -eq 'Online') {
                    Write-Host "[INFO ]   Cluster IP Address resource is Online." -ForegroundColor Green
                } else {
                    Write-Host "[WARN ]   Cluster IP Address resource did not come Online within 30s - check manually." -ForegroundColor Yellow
                }
            } catch {
                Write-Host "[WARN ]   Start-ClusterResource failed: $($_.Exception.Message)" -ForegroundColor Yellow
            }
        }
    }

    Write-Host "[INFO ] S2D network configuration complete."
}

function Invoke-AddClusterNode {
    <#
    .SYNOPSIS
        Add a node to the EXISTING cluster.

    .DESCRIPTION
        Thin wrapper around Add-ClusterNode. Assumes the candidate node is
        already prepared (Sections 1-6 + Section 8 done, rebooted). Can be
        run from any existing cluster member OR from the candidate node
        itself, as long as the runner can reach the cluster name over
        SMB/RPC.
    #>
    Write-AgcSectionBanner -Number 13 -Title "Add Node to Existing Cluster"

    Write-Host "REMINDER - the candidate node must already have these completed:" -ForegroundColor Yellow
    Write-Host "  Section 1  WinRM Enablement"        -ForegroundColor White
    Write-Host "  Section 2  Domain Join"             -ForegroundColor White
    Write-Host "  Section 3  Disk Partitioning"       -ForegroundColor White
    Write-Host "  Section 4  Altiris & WIM Cleanup"   -ForegroundColor White
    Write-Host "  Section 5  Pagefile Reset"          -ForegroundColor White
    Write-Host "  Section 6  Feature Installation (then reboot)" -ForegroundColor White
    Write-Host "  Section 8  Network Configuration"   -ForegroundColor White
    Write-Host ""
    Write-Host "Storage transport is IPv6 link-local (fe80::/64) - no DHCP / no static IPs needed." -ForegroundColor Gray
    Write-Host "This menu can be run from any cluster member OR from the new node itself." -ForegroundColor Gray
    Write-Host ""

    $newNode = Read-Host -Prompt "Enter new node short name (e.g. cys06dimp06c)"
    if ([string]::IsNullOrWhiteSpace($newNode)) {
        Write-Host "[INFO] No node provided. Cancelled." -ForegroundColor Yellow
        return
    }
    $shortName = ($newNode.Trim().Trim('"').Trim("'") -split '\.')[0]

    $clusterName = Read-Host -Prompt "Enter target cluster name (leave blank to use local cluster)"
    if ([string]::IsNullOrWhiteSpace($clusterName)) {
        try { $clusterName = (Get-Cluster -ErrorAction Stop).Name }
        catch {
            Write-Host "[ERROR] No local cluster on this machine. Specify the cluster name explicitly." -ForegroundColor Red
            return
        }
    }
    $clusterName = $clusterName.Trim()

    Write-Host "`nAdding '$shortName' to cluster '$clusterName' ..." -ForegroundColor Yellow
    try {
        # PS5.1 binder bug: Add-ClusterNode -Name is typed [StringCollection] and
        # cannot coerce [string]. Build the collection explicitly.
        $sc = New-Object System.Collections.Specialized.StringCollection
        [void]$sc.Add($shortName)

        # If $clusterName matches the local cluster, omit -Cluster entirely.
        # This bypasses DNS resolution of the cluster CNO — critical when the CNO
        # only has an AAAA record (IPv6 ULA) and no A record registered in DNS,
        # which causes Add-ClusterNode to fail with "check the spelling of the
        # cluster name" even though the cluster is healthy.
        $localCluster = $null
        try { $localCluster = Get-Cluster -ErrorAction Stop } catch { }
        if ($localCluster -and $localCluster.Name -ieq $clusterName) {
            Add-ClusterNode -Name $sc -ErrorAction Stop | Out-Null
        } else {
            Add-ClusterNode -Cluster $clusterName -Name $sc -ErrorAction Stop | Out-Null
        }
        Write-Host "[SUCCESS] '$shortName' added to cluster '$clusterName'." -ForegroundColor Green

        # Re-apply IPv4 disable on the new node's vSMB vNICs.
        # When ATC reconciles the cluster-wide intent after Add-ClusterNode it can
        # re-enable the ms_tcpip binding on vSMB vNICs, undoing what Section 8 did.
        # Explicitly disable it here to maintain the fe80::-only storage transport standard.
        # Use FQDN for Invoke-Command — WinRM short-name resolution often fails in
        # air-gap environments where DNS only registers fully-qualified records.
        $fqdn = if ($script:AgcDnsDomain) { "$shortName.$script:AgcDnsDomain" } else { $shortName }

        # Wait for ATC to create vSMB adapters on the new node before disabling IPv4.
        # ATC reconciliation of the cluster-wide intent happens asynchronously after
        # Add-ClusterNode returns and may take 30-120s. Without this wait the
        # Disable-NetAdapterBinding below runs before vSMB adapters exist — silent no-op.
        Write-Host "[INFO] Waiting for ATC to create vSMB adapters on '$fqdn'..." -ForegroundColor Yellow
        $deadline = (Get-Date).AddSeconds(120)
        $vSmbReady = $false
        do {
            Start-Sleep -Seconds 10
            try {
                $count = Invoke-Command -ComputerName $fqdn -ScriptBlock {
                    @(Get-NetAdapter | Where-Object { $_.Name -like 'vSMB(*' }).Count
                } -ErrorAction Stop
                if ($count -ge 2) { $vSmbReady = $true; break }
                Write-Host "[INFO]   vSMB adapter count: $count (waiting for 2)..." -ForegroundColor Gray
            } catch { }
        } while ((Get-Date) -lt $deadline)

        if (-not $vSmbReady) {
            Write-Host "[WARN] vSMB adapters not found on '$fqdn' after 120s - IPv4 disable may be incomplete." -ForegroundColor Yellow
        }

        Write-Host "[INFO] Disabling IPv4 on vSMB vNICs of '$fqdn'..." -ForegroundColor Yellow
        try {
            Invoke-Command -ComputerName $fqdn -ScriptBlock {
                Get-NetAdapter | Where-Object { $_.Name -like 'vSMB(*' } | ForEach-Object {
                    Disable-NetAdapterBinding -Name $_.Name -ComponentID ms_tcpip -ErrorAction SilentlyContinue
                    Write-Host "  Disabled IPv4 on $($_.Name)"
                }
            } -ErrorAction Stop
            Write-Host "[INFO] IPv4 disabled on vSMB vNICs of '$fqdn'." -ForegroundColor Green
        } catch {
            Write-Host "[WARN] Could not disable IPv4 on '$fqdn' vSMB NICs: $($_.Exception.Message)" -ForegroundColor Yellow
            Write-Host "       Fix manually: Invoke-Command -ComputerName $fqdn -ScriptBlock { Get-NetAdapter | Where-Object { `$_.Name -like 'vSMB(*' } | ForEach-Object { Disable-NetAdapterBinding -Name `$_.Name -ComponentID ms_tcpip } }" -ForegroundColor Yellow
        }

        Write-Host "Next: run Section 10 (S2D Validation) to confirm the now-balanced cluster." -ForegroundColor Gray
    } catch {
        Write-Host "[ERROR] Add-ClusterNode failed: $($_.Exception.Message)" -ForegroundColor Red
    }
}

#endregion

#region Menu System

function Show-Menu {
    Clear-Host
    Write-Host "===============================================" -ForegroundColor Cyan
    Write-Host " AGC S2D Post-Configuration Menu" -ForegroundColor Cyan
    Write-Host " Version: $script:AgcVersion" -ForegroundColor DarkCyan
    Write-Host "===============================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host " 1. WinRM Enablement" -ForegroundColor White
    Write-Host " 2. Domain Join" -ForegroundColor White
    Write-Host " 3. Disk Partitioning" -ForegroundColor White
    Write-Host " 4. Altiris & WIM Cleanup" -ForegroundColor White
    Write-Host " 5. Pagefile Reset" -ForegroundColor White
    Write-Host " 6. Feature Installation" -ForegroundColor White
    Write-Host " 7. Cluster Creation (First-Time Only)" -ForegroundColor White
    Write-Host " 8. Network Configuration" -ForegroundColor White
    Write-Host " 9. Witness Configuration" -ForegroundColor White
    Write-Host "10. S2D Validation" -ForegroundColor White
    Write-Host "11. S2D Setup" -ForegroundColor White
    Write-Host "12. Finalization" -ForegroundColor White
    Write-Host "13. Add Node(s) to Existing Cluster" -ForegroundColor White
    Write-Host ""
    Write-Host " 0. Exit" -ForegroundColor Red
    Write-Host ""
    Write-Host "===============================================" -ForegroundColor Cyan
}

function Invoke-MenuSelection {
    param([string]$Selection)

    switch ($Selection) {
        '1'  { Invoke-WinRMEnablement }
        '2'  { Invoke-DomainJoin }
        '3'  { Invoke-DiskPartitioning }
        '4'  { Invoke-AltirisCleanup }
        '5'  { Invoke-PagefileReset }
        '6'  { Invoke-FeatureInstallation }
        '7'  { Invoke-ClusterCreation }
        '8'  { Invoke-NetworkConfiguration }
        '9'  { Invoke-WitnessConfiguration }
        '10' { Invoke-S2DValidation }
        '11' { Invoke-S2DSetup }
        '12' { Invoke-Finalization }
        '13' { Invoke-AddClusterNode }
        '0'  {
            Write-Host "`nExiting..." -ForegroundColor Yellow
            return $false
        }
        default {
            Write-Host "`n[ERROR] Invalid selection. Please try again." -ForegroundColor Red
        }
    }

    if ($Selection -ne '0') {
        Write-Host "`nPress Enter to return to menu..." -ForegroundColor Gray
        Read-Host | Out-Null
    }

    return ($Selection -notin @('0'))
}

#endregion

#region Main Execution

do {
    Show-Menu
    $selection = Read-Host "Enter your choice"
    $continue = Invoke-MenuSelection -Selection $selection
} while ($continue)

#endregion

# End of AGC_PostConfig_S2D.ps1
