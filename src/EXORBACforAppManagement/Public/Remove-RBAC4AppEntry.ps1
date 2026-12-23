<#
.SYNOPSIS
Safely removes the Exchange Online RBAC scoping that New-RBAC4AppEntry creates for an Entra
application.

.DESCRIPTION
Remove-RBAC4AppEntry is the teardown counterpart to New-RBAC4AppEntry. It resolves an Entra
application / service principal (by display name, AppId, or service principal object id), derives the
scope group name the same way New-RBAC4AppEntry does ("{GroupPrefix}-{DisplayName}",
sanitized via Format-RBAC4AppSafeName) and the management scope name ("{ManagementScopePrefix}-{DisplayName}"
or -ManagementScopeName), and removes, in order:

  1. this application's Exchange Online management role assignments bound to that management scope
     (-CustomResourceScope) or directly to the scope group (-RecipientGroupScope, the default
     -AssignmentScope of New-/Set-RBAC4AppEntry and New-RBAC4AppConfig, and the pre-0.7.0 model),
  2. the management scope itself, if one exists (skipped while another identity's assignment still
     uses it), and
  3. for -ScopeKind Group, the scope group itself (never a HybridMailEnabledSecurityGroup).

Before removing anything the function runs two safety checks and ABORTS (removing nothing) if either
fails:

  * Foreign role assignments - if any management role assignment bound to the management scope or
    scoped to the group resolves to a DIFFERENT identity than this service principal, the scope is
    still in use and removal is refused.
  * Real members - if the group has any member other than the bootstrap placeholder
    (-BootstrapMember, default 'GraphAPI-Dummy'), the group is still in use and removal is refused.

The Exchange Online service principal pointer ("{DisplayName}_SP") is intentionally left in place
because it may be shared by other scoping. There is no -Role parameter: the safety question is about
the scope as a whole, so the teardown removes all of this app's assignments bound to the management
scope (or legacy assignments scoped directly to the group) or nothing at all.

The function supports -WhatIf and -Confirm through SupportsShouldProcess; under -WhatIf no removals
are performed and IsRemoved is reported as false.

.PARAMETER RegisteredAppName
Display name of the registered application or service principal. Default parameter set; must resolve
to exactly one service principal.

.PARAMETER AppId
Application (client) id of the registered application. GUID-validated.

.PARAMETER SpObjectId
Object id of the target service principal. GUID-validated.

.PARAMETER GroupPrefix
Prefix used when building the scope group name (matching New-RBAC4AppEntry). When omitted,
defaults to 'USRACo1P'
(CloudMailEnabledSecurityGroup), 'UDLRAo1P' (DistributionList), 'Um365RAo1P' (M365Group), or 'USRAHo1P'
(HybridMailEnabledSecurityGroup) based on -AccessGroupType.

.PARAMETER AccessGroupName
Explicit scope group name to tear down instead of generating one from GroupPrefix and the
resolved display name. Required when -AccessGroupType is HybridMailEnabledSecurityGroup.

.PARAMETER AccessGroupType
Kind of group that backs the RBAC scope (CloudMailEnabledSecurityGroup, DistributionList,
M365Group, or HybridMailEnabledSecurityGroup). Defaults to CloudMailEnabledSecurityGroup (matching
New-RBAC4AppEntry). A HybridMailEnabledSecurityGroup is on-prem/hybrid-synced and is NEVER deleted by
this function - only this application's role assignments are detached; a CloudMailEnabledSecurityGroup
or DistributionList is removed with Remove-DistributionGroup, an M365Group with Remove-UnifiedGroup.
The pre-0.9.0 name MailEnabledSecurityGroup is still accepted for HybridMailEnabledSecurityGroup.

.PARAMETER ScopeKind
Kind of management scope that was provisioned (Group default, Recipients, Tag, Filter). Only Group
has a backing scope group to tear down; the filter parameters are not needed for removal.

.PARAMETER ManagementScopeName
Explicit management scope name. Cannot be combined with -ManagementScopePrefix.

.PARAMETER ManagementScopePrefix
Prefix of the generated management scope name "{Prefix}-{DisplayName}". Default 'MSRAo1P'.

.PARAMETER BootstrapMember
Bootstrap placeholder member to ignore when deciding whether the group has real members. Defaults to
'GraphAPI-Dummy' (matching New-RBAC4AppEntry).

.PARAMETER FailOnError
When set, a summary whose Errors is non-empty is still emitted, and one error record is also written
to the error stream (error id 'RBAC4AppOperationFailed', with the summary as its TargetObject).
Combine with -ErrorAction Stop (or $ErrorActionPreference = 'Stop') to make CI/CD scripts fail on
any per-item error. Without it, per-item errors are reported only in the summary's Errors property
(check `$result.Errors.Count -eq 0` in automation).

.EXAMPLE
Remove-RBAC4AppEntry -RegisteredAppName 'Contoso Mail App' -WhatIf -Verbose

Shows the role assignments, management scope, and scope group that would be removed for the resolved application,
without making changes.

.EXAMPLE
Remove-RBAC4AppEntry -AppId '11111111-2222-3333-4444-555555555555'

Removes this application's role assignments, management scope, and scoped group, but only if no
foreign assignments and no real members are present.

.OUTPUTS
PSCustomObject

A summary object with the resolved identity, the scope group name and whether it existed, the
assignments bound to the management scope or legacy group scope partitioned into own/foreign, the real members found, what was
removed (AssignmentsRemoved, ManagementScopeRemoved, GroupRemoved), LegacyGroupName (set when a defaults-only
run refused to touch an application that still has its pre-0.9.0 'UDLRAo1P-*' list but no 'USRACo1P-*'
group - pass -AccessGroupType DistributionList), an overall IsRemoved flag, a Reason when removal was
refused or skipped, and any Warnings/Errors.

.NOTES
Requires a connected Exchange Online session only (Get-ServicePrincipal, Get-ConnectionInformation,
Get-UnifiedGroup, Get-UnifiedGroupLinks, Get-ManagementScope, Get-ManagementRoleAssignment,
Remove-ManagementRoleAssignment, Remove-ManagementScope, Remove-UnifiedGroup). No Microsoft Graph session is needed; the
application is resolved against the Exchange Online service principal pointer already registered
via Register-EXOServicePrincipal, New-RBAC4AppEntry, or Invoke-RBAC4AppConfig. Inverse of
New-RBAC4AppEntry; the safe companion to Test-RBAC4AppEntry.
#>
function Remove-RBAC4AppEntry {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'ByName')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName, ParameterSetName = 'ByName')]
        [Alias('DisplayName','Name')]
        [ValidateNotNullOrEmpty()]
        [string] $RegisteredAppName,

        [Parameter(Mandatory, ValueFromPipelineByPropertyName, ParameterSetName = 'ByAppId')]
        [Alias('ClientId','ApplicationId')]
        [ValidatePattern('^[0-9a-fA-F]{8}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{12}$')]
        [string] $AppId,

        [Parameter(Mandatory, ValueFromPipelineByPropertyName, ParameterSetName = 'BySpObjectId')]
        [Alias('Id','ObjectId','ServicePrincipalId')]
        [ValidatePattern('^[0-9a-fA-F]{8}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{12}$')]
        [string] $SpObjectId,

        [Parameter()]
        [string] $GroupPrefix = $null,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string] $AccessGroupName,

        [Parameter()]
        [ValidateSet('CloudMailEnabledSecurityGroup', 'DistributionList', 'M365Group', 'HybridMailEnabledSecurityGroup', 'MailEnabledSecurityGroup')]
        [string] $AccessGroupType = 'CloudMailEnabledSecurityGroup',

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string] $BootstrapMember = 'GraphAPI-Dummy',

        [Parameter()]
        [ValidateSet('Group', 'Recipients', 'Tag', 'Filter')]
        [string] $ScopeKind = 'Group',

        [Parameter()]
        [ValidateLength(1, 64)]
        [string] $ManagementScopeName,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string] $ManagementScopePrefix = $script:RBAC4AppDefaultManagementScopePrefix,

        [Parameter()]
        [switch] $FailOnError
    )

    begin {
        $tenantid = $null
        try { $tenantid = Get-ConnectionInformation -ErrorAction Stop | Select-Object -First 1 -ExpandProperty TenantId }
        catch { Write-Verbose -Message "Could not read tenant id from Get-ConnectionInformation: $($_.Exception.Message)" }
    }

    process {
        # Invalid parameter combinations terminate before any work (same as New-/Set-RBAC4AppEntry).
        if ($PSBoundParameters.ContainsKey('ManagementScopeName') -and $PSBoundParameters.ContainsKey('ManagementScopePrefix')) {
            throw "Parameters -ManagementScopeName and -ManagementScopePrefix cannot be used together."
        }

        $AccessGroupType = ConvertTo-RBAC4AppAccessGroupType -AccessGroupType $AccessGroupType
        if (-not $PSBoundParameters.ContainsKey('GroupPrefix')) {
            $GroupPrefix = Get-RBAC4AppDefaultGroupPrefix -AccessGroupType $AccessGroupType
        }

        $result = [ordered]@{
            ParameterSet        = $PSCmdlet.ParameterSetName
            IdentityInput       = $RegisteredAppName
            ResolvedDisplay     = $null
            AppId               = $null
            SpObjectId          = $null
            TenantId            = $tenantid
            ScopeKind           = $ScopeKind
            AccessGroupType     = if ($ScopeKind -eq 'Group') { $AccessGroupType } else { $null }
            ManagementScopeName    = $null
            ManagementScopeExisted = $false
            ManagementScopeRemoved = $false
            ScopeGroupName      = $null
            ScopeGroupExisted   = $false
            LegacyGroupName     = $null
            AssignmentsScoped   = @()
            OwnAssignments      = @()
            ForeignAssignments  = @()
            RealMembers         = @()
            AssignmentsRemoved  = @()
            GroupRemoved        = $false
            IsRemoved           = $false
            Reason              = $null
            Warnings            = @()
            Errors              = @()
        }

        try {
            foreach ($ignoredMsg in @(Get-RBAC4AppScopeKindWarning -ScopeKind $ScopeKind -BoundParameters $PSBoundParameters)) {
                $result.Warnings += $ignoredMsg
            }

            # --- Resolve the service principal depending on parameter set. One directory read
            # (fail closed) serves both the identity lookup and the own/foreign partition below.
            $spIndex = Get-RBAC4AppServicePrincipalIndex
            $sp = $null
            switch ($PSCmdlet.ParameterSetName) {
                'BySpObjectId' {
                    $result.IdentityInput = $SpObjectId
                    $sp = Resolve-RBAC4AppServicePrincipal -SpObjectId $SpObjectId -Directory $spIndex.All
                }
                'ByAppId' {
                    $result.IdentityInput = $AppId
                    $sp = Resolve-RBAC4AppServicePrincipal -AppId $AppId -Directory $spIndex.All
                }
                'ByName' {
                    $sp = Resolve-RBAC4AppServicePrincipal -DisplayName $RegisteredAppName -Directory $spIndex.All
                }
            }
            if (-not $sp) {
                throw "No Exchange Online service principal found matching the supplied identity. It must already be registered via Register-EXOServicePrincipal, New-RBAC4AppEntry, or Invoke-RBAC4AppConfig."
            }

            $result.ResolvedDisplay = $sp.DisplayName
            $result.AppId           = $sp.AppId
            $result.SpObjectId      = $sp.Id

            # --- Scope group name (same rule as New-RBAC4AppEntry; read cmdlet per type). Only
            # relevant for -ScopeKind Group; other kinds have no backing group.
            $umGroupName = $null
            $group = $null
            $isMesg = ($ScopeKind -eq 'Group' -and $AccessGroupType -eq 'HybridMailEnabledSecurityGroup')
            if ($ScopeKind -eq 'Group') {
                if ($PSBoundParameters.ContainsKey('AccessGroupName')) {
                    $umGroupName = (Resolve-RBAC4AppScopeGroupIdentity -AccessGroupType $AccessGroupType -Name $AccessGroupName).Name
                }
                elseif ($isMesg) {
                    throw "-AccessGroupName is required when -AccessGroupType is HybridMailEnabledSecurityGroup."
                }
                else {
                    $umGroupName = Get-RBAC4AppScopeGroupName -Prefix $GroupPrefix -DisplayName $sp.DisplayName -AppId $sp.AppId
                }
                $result.ScopeGroupName = $umGroupName

                # Pre-0.9.0 guard: with the defaults, an app that still has its 'UDLRAo1P-*' list (the
                # default before 0.9.0) but no 'USRACo1P-*' group would be torn down against the wrong
                # group (its management scope could still be removed) - refuse and remove nothing.
                $legacyGroup = Get-RBAC4AppLegacyScopeGroupName -BoundParameters $PSBoundParameters -AccessGroupType $AccessGroupType -CurrentGroupName $umGroupName -DisplayName $sp.DisplayName -AppId $sp.AppId
                if ($legacyGroup) {
                    $result.LegacyGroupName = $legacyGroup
                    $result.Reason = "Refusing to remove: scope group '$legacyGroup' (a DistributionList, the default before 0.9.0) exists for this application but '$umGroupName' does not; nothing was removed. Re-run with -AccessGroupType DistributionList to tear down the existing list."
                    $result.IsRemoved = $false
                    Write-Warning -Message $result.Reason
                    return
                }

                # Fail closed: a failed read must not look like "no group", which would skip the
                # member check below.
                try { $group = Get-RBAC4AppScopeGroup -AccessGroupType $AccessGroupType -Name $umGroupName }
                catch {
                    $result.Reason = "Safety check could not be completed (reading group '$umGroupName' failed); nothing was removed."
                    $result.Errors += "Failed to read group '$umGroupName': $($_.Exception.Message)"
                    $result.IsRemoved = $false
                    Write-Warning -Message $result.Reason
                    return
                }
                $result.ScopeGroupExisted = [bool]$group
            }

            # --- Management scope (same name rule as New-RBAC4AppEntry).
            $scopeName = Get-RBAC4AppManagementScopeName -DisplayName $sp.DisplayName -Prefix $ManagementScopePrefix -Name $ManagementScopeName -AppId $sp.AppId
            $result.ManagementScopeName = $scopeName
            $scopeObj = $null
            try { $scopeObj = Get-ManagementScope -Identity $scopeName -ErrorAction Stop | Select-Object -First 1 }
            catch {
                if (-not (Test-RBAC4AppNotFoundError -ErrorRecord $_)) {
                    $result.Reason = "Safety check could not be completed (reading management scope '$scopeName' failed); nothing was removed."
                    $result.Errors += "Failed to read management scope '$scopeName': $($_.Exception.Message)"
                    $result.IsRemoved = $false
                    Write-Warning -Message $result.Reason
                    return
                }
                Write-Verbose -Message "Management scope '$scopeName' not found: $($_.Exception.Message)"
            }
            $result.ManagementScopeExisted = [bool]$scopeObj

            # --- Assignments bound to the management scope, or (legacy) directly to the scope group.
            # Client-side filter: there is no -App/-CustomResourceScope filter on the EXO cmdlet.
            # Fail closed: this read feeds the foreign-assignment safety gate, so a read failure must
            # abort the teardown rather than look like "no foreign assignments".
            $scopeStates = @{}
            try { $allAssignments = @(Get-ManagementRoleAssignment -ErrorAction Stop) }
            catch {
                $result.Reason = "Safety check could not be completed (reading role assignments failed); nothing was removed."
                $result.Errors += "Failed to read role assignments: $($_.Exception.Message)"
                $result.IsRemoved = $false
                Write-Warning -Message $result.Reason
                return
            }
            $scoped = $allAssignments | Where-Object {
                if (-not $_) { return $false }
                $st = (Get-RBAC4AppAssignmentScopeState -Assignment $_ -ManagementScopeName $scopeName -LegacyGroupName $umGroupName).State
                $scopeStates[[string]$_.Name] = $st
                $st -in @('Target', 'LegacyGroup')
            }
            $result.AssignmentsScoped = @($scoped | ForEach-Object { [string]$_.Name })

            # --- Partition own vs foreign by assignee, exactly (same rule as Get-RBAC4AppEntry): an
            # assignment is "own" - and so removed - only when its resolved assignee is this service
            # principal. Never a name substring: '-RegisteredAppName Mail' must not claim (and delete)
            # another app's assignments. An unresolved assignee, or one resolved only by the name
            # heuristic, counts as foreign, which blocks removal instead of deleting it.
            $assigneeCache = @{}
            $own = @()
            $foreign = @()
            foreach ($a in $scoped) {
                $assignee = Resolve-RBAC4AppAssignee -Assignment $a -Index $spIndex -AllAssignments $allAssignments -Cache $assigneeCache
                $isOwn = Test-RBAC4AppAssigneeMatch -Assignee $assignee -Application $sp
                if ($isOwn -and $assignee.ServicePrincipalIdSource -eq 'NameHeuristic') {
                    $isOwn = $false
                    $result.Warnings += "Role assignment '$([string]$a.Name)' was matched to this application only by its generated name; treated as foreign, so nothing is removed. Remove it explicitly after verifying it."
                }
                if ($isOwn) { $own += $a } else { $foreign += $a }
            }
            $result.OwnAssignments     = @($own | ForEach-Object { [string]$_.Name })
            $result.ForeignAssignments = @($foreign | ForEach-Object { [string]$_.Name })
            $foreignOnScope = @($foreign | Where-Object { $scopeStates[[string]$_.Name] -eq 'Target' })

            # --- Real members (ignore the bootstrap placeholder).
            $realMembers = @()
            if ($group) {
                # Fail closed (except for a never-deleted HybridMailEnabledSecurityGroup): a failed member
                # read must not look like "no real members" and let the group be deleted.
                $memberReadAction = if ($isMesg) { 'SilentlyContinue' } else { 'Stop' }
                try {
                    $links = if ($AccessGroupType -eq 'M365Group') {
                        @(Get-UnifiedGroupLinks -Identity $umGroupName -LinkType Members -ResultSize Unlimited -ErrorAction $memberReadAction)
                    }
                    else {
                        @(Get-DistributionGroupMember -Identity $umGroupName -ResultSize Unlimited -ErrorAction $memberReadAction)
                    }
                }
                catch {
                    $result.Reason = "Safety check could not be completed (reading members of '$umGroupName' failed); nothing was removed."
                    $result.Errors += "Failed to read members of '$umGroupName': $($_.Exception.Message)"
                    $result.IsRemoved = $false
                    Write-Warning -Message $result.Reason
                    return
                }
                foreach ($l in $links) {
                    if (-not $l) { continue }
                    $smtp = [string]$l.PrimarySmtpAddress
                    $name = [string]$l.Name
                    if (($smtp -and $smtp -eq $BootstrapMember) -or ($name -and $name -eq $BootstrapMember)) { continue }
                    $realMembers += if ($smtp) { $smtp } else { $name }
                }
            }
            $result.RealMembers = @($realMembers)

            # --- Safety gate: abort (remove nothing) when the group / scope is still in use. A
            # HybridMailEnabledSecurityGroup is exempt: it is on-prem/hybrid-synced and never deleted, so
            # only this app's assignments (and the scope, when unused) are detached.
            if (-not $isMesg -and ($foreign.Count -gt 0 -or $realMembers.Count -gt 0)) {
                $target = if ($umGroupName) { "'$umGroupName' / management scope '$scopeName'" } else { "management scope '$scopeName'" }
                $parts = @()
                if ($foreign.Count -gt 0)     { $parts += "$($foreign.Count) foreign role assignment(s) scoped to it" }
                if ($realMembers.Count -gt 0) { $parts += "$($realMembers.Count) member(s) beyond the '$BootstrapMember' placeholder" }
                $result.Reason = "Refusing to remove $target`: it is still in use ($($parts -join '; '))."
                $result.IsRemoved = $false
                Write-Warning -Message $result.Reason
                return
            }

            # --- Remove this app's assignments first (EXO refuses to delete a scope still in use).
            $removedAny = $false
            foreach ($a in $own) {
                $name = [string]$a.Name
                if ($PSCmdlet.ShouldProcess($name, 'Remove-ManagementRoleAssignment')) {
                    try {
                        Remove-ManagementRoleAssignment -Identity $name -Confirm:$false -ErrorAction Stop
                        $result.AssignmentsRemoved += $name
                        $removedAny = $true
                    }
                    catch {
                        $result.Errors += "Failed to remove role assignment '$name': $($_.Exception.Message)"
                    }
                }
            }

            # --- Then the management scope, unless another identity's assignment still uses it.
            if ($scopeObj) {
                if ($foreignOnScope.Count -gt 0) {
                    $result.Warnings += "Management scope '$scopeName' is still used by $($foreignOnScope.Count) foreign role assignment(s) and was left in place."
                }
                elseif ($result.Errors.Count -gt 0) {
                    $result.Warnings += "Management scope '$scopeName' was left in place because removing role assignments failed."
                }
                elseif ($PSCmdlet.ShouldProcess($scopeName, 'Remove-ManagementScope')) {
                    try {
                        Remove-ManagementScope -Identity $scopeName -Confirm:$false -ErrorAction Stop
                        $result.ManagementScopeRemoved = $true
                        $removedAny = $true
                    }
                    catch {
                        $result.Errors += "Failed to remove management scope '$scopeName': $($_.Exception.Message)"
                    }
                }
            }

            # --- Finally the scope group (Group kind only; a HybridMailEnabledSecurityGroup is never deleted).
            if ($isMesg) {
                $result.Reason = "HybridMailEnabledSecurityGroup '$umGroupName' is on-prem/hybrid-synced and was left in place; only this application's role assignments and management scope were detached."
                $result.IsRemoved = ($result.Errors.Count -eq 0) -and $removedAny
                if (-not $result.IsRemoved -and $WhatIfPreference) {
                    $result.Reason = 'WhatIf: no changes were made.'
                }
                return
            }

            if ($ScopeKind -eq 'Group') {
                $groupRemoveAction = if ($AccessGroupType -in $script:RBAC4AppDistributionGroupTypes) { 'Remove-DistributionGroup' } else { 'Remove-UnifiedGroup' }
                if (-not $group) {
                    $result.Warnings += "$AccessGroupType '$umGroupName' did not exist; only role assignments and the management scope (if any) were processed."
                }
                elseif ($PSCmdlet.ShouldProcess($umGroupName, $groupRemoveAction)) {
                    try {
                        if ($AccessGroupType -in $script:RBAC4AppDistributionGroupTypes) {
                            Remove-DistributionGroup -Identity $umGroupName -BypassSecurityGroupManagerCheck -Confirm:$false -ErrorAction Stop
                        }
                        else {
                            Remove-UnifiedGroup -Identity $umGroupName -Confirm:$false -ErrorAction Stop
                        }
                        $result.GroupRemoved = $true
                        $removedAny = $true
                    }
                    catch {
                        $result.Errors += "Failed to remove $AccessGroupType '$umGroupName': $($_.Exception.Message)"
                    }
                }
            }

            # IsRemoved is true only when the group and management scope are gone (or never
            # existed / not applicable) and no errors occurred.
            $result.IsRemoved = ($result.Errors.Count -eq 0) -and
                                ($result.GroupRemoved -or -not $group) -and
                                ($result.ManagementScopeRemoved -or -not $scopeObj) -and
                                $removedAny
            if (-not $result.IsRemoved -and -not $result.Reason -and $WhatIfPreference) {
                $result.Reason = 'WhatIf: no changes were made.'
            }

        }
        catch {
            $result.Errors += $_.Exception.Message
        }
        finally {
            # Emitted here (not inside try) so a -FailOnError terminating error is never re-caught above.
            Write-RBAC4AppResult -Result $result -Cmdlet $PSCmdlet -FailOnError:$FailOnError
        }
    }
}
