<#
.SYNOPSIS
Reconciles a registered application's Exchange Online RBAC scoping to the desired state: repairs
missing components, tops up scope group membership, and can move the role assignments to a
different management-scope backing group.

.DESCRIPTION
Set-RBAC4AppEntry is the "make it so" companion to Test-RBAC4AppEntry (which only reports) and
New-RBAC4AppEntry (which creates everything from scratch). It resolves the application against the
Exchange Online service principal pointer already registered for it (by display name, AppId, or
service principal object id) - no Microsoft Graph session is required - and brings the components
New-RBAC4AppEntry provisions into the desired state, changing only what is needed:

  1. the scoped group ("{GroupPrefix}-{DisplayName}", sanitized via Format-RBAC4AppSafeName) is created
     if it is missing (delegated to New-RBAC4AppScopeGroup),
  2. the Exchange Online service principal pointer ("{DisplayName}_SP") is created if it is missing
     (delegated to Register-EXOServicePrincipal),
  3. the requested -Members are added to the group if they are not already members (additive only -
     existing members are never removed), and
  4. one Exchange Online management role assignment exists per requested role, named the same way
     New-RBAC4AppEntry names them ("{ShortRoleToken}-{DisplayName}") and bound per -AssignmentScope:
     directly to the target scope group (RecipientGroupScope, the default for -ScopeKind Group) or to
     the application's management scope (ManagementScope, -CustomResourceScope). A missing assignment
     is created; an assignment bound elsewhere is re-pointed in place with Set-ManagementRoleAssignment
     (-RecipientGroupScope or -CustomResourceScope), falling back to remove + recreate under the same
     name. This is the migration path between the two models in either direction; a management scope
     left behind by a move to RecipientGroupScope is not removed.
  5. for ManagementScope only, the management scope ("{ManagementScopePrefix}-{DisplayName}", or
     -ManagementScopeName) exists with the filter for -ScopeKind (Group: MemberOfGroup -eq '<target
     group DN>'; Recipients; Tag; Filter - see New-RBAC4AppEntry). It is created when missing and its
     filter is updated when it drifted.

Changing the scope group: supply -NewGroupName (an explicit group name) or -NewGroupPrefix (builds
"{NewGroupPrefix}-{DisplayName}"). The target scope group is ensured to exist and the role assignments
(RecipientGroupScope) or the management scope's filter (ManagementScope) are re-pointed at it (the
scope and the role assignments keep their names). The old group is
left in place (use Remove-RBAC4AppEntry to tear it down once it is no longer in use); members are
not migrated. Switching -ScopeKind (e.g. from Group to Recipients) likewise just rewrites the
scope's filter.

Applications provisioned before 0.9.0: the default scope group used to be a DistributionList
('UDLRAo1P-{DisplayName}'); it is now a CloudMailEnabledSecurityGroup ('USRACo1P-{DisplayName}').
When -AccessGroupType, -AccessGroupName, and -GroupPrefix are all omitted and the application still
has its 'UDLRAo1P-*' list but no 'USRACo1P-*' group, nothing is changed: the result carries the old
group in LegacyGroupName and an error asking for -AccessGroupType DistributionList (keep the list) or
an explicit -AccessGroupType CloudMailEnabledSecurityGroup (create the security group and move the
role assignments onto it).

For an application that has never been registered in Exchange Online (its service principal pointer
does not exist yet), none of -RegisteredAppName, -AppId, or -SpObjectId alone is enough to resolve
it: supply all three together (-AppId, -SpObjectId, and -RegisteredAppName as the display name) to
bootstrap the pointer as part of reconciliation, or provision it first with New-RBAC4AppConfig +
Invoke-RBAC4AppConfig.

The function supports -WhatIf and -Confirm through SupportsShouldProcess (ConfirmImpact High), so each
change is confirmed interactively unless -Confirm:$false / -Force-style suppression is used. Under
-WhatIf no changes are made and IsValid reflects the actual (unchanged) state.

.PARAMETER RegisteredAppName
Display name of the registered application. Used to resolve an already-registered Exchange Online
service principal pointer by name, and as the display name when bootstrapping a never-before-seen
application together with -AppId and -SpObjectId.

.PARAMETER AppId
Application (client) id of the registered application. GUID-validated.

.PARAMETER SpObjectId
Object id of the target service principal. GUID-validated.

.PARAMETER Role
Exchange Online application roles to ensure are assigned. Short names such as Mail.Send are normalized
to Application Mail.Send. Defaults to 'Application Mail.Send' (matching New-RBAC4AppEntry).

.PARAMETER Members
Optional recipients to ensure are members of the scope group. Each is resolved through
Get-Recipient and added if absent. Membership is additive: members already present are left as-is and
nothing is removed.

.PARAMETER ManagedBy
One or more recipients assigned as the scope group's owners when the group must be created.
Defaults to 'GraphAPI-Dummy-owner' (matching New-RBAC4AppEntry).

.PARAMETER GroupPrefix
Prefix used when building the current scope group name (matching New-RBAC4AppEntry). When
omitted, defaults to 'USRACo1P'
(CloudMailEnabledSecurityGroup), 'UDLRAo1P' (DistributionList), 'Um365RAo1P' (M365Group), or 'USRAHo1P'
(HybridMailEnabledSecurityGroup) based on -AccessGroupType.

.PARAMETER AccessGroupName
Explicit current scope group name to reconcile instead of generating one from GroupPrefix and
the resolved display name. Required when -AccessGroupType is HybridMailEnabledSecurityGroup.

.PARAMETER AccessGroupType
Kind of group that backs the RBAC scope (CloudMailEnabledSecurityGroup, DistributionList, M365Group,
or HybridMailEnabledSecurityGroup). Defaults to CloudMailEnabledSecurityGroup (matching
New-RBAC4AppEntry). A module-managed group (every type but the hybrid one) that is not
send-restricted gets the restriction applied (sender authentication required, only the -ManagedBy
owner(s) may send). A HybridMailEnabledSecurityGroup is on-prem/hybrid-synced: it is never created
or modified, and -Members, -ManagedBy, and -BootstrapMember are all ignored (membership and
ownership are managed on-premises). The pre-0.9.0 name MailEnabledSecurityGroup is still accepted for HybridMailEnabledSecurityGroup.

.PARAMETER BootstrapMember
Optional initial member passed when the scope group must be created. Defaults
to 'GraphAPI-Dummy'.

.PARAMETER NewGroupPrefix
Optional. Switch the role assignments to a group named "{NewGroupPrefix}-{DisplayName}" (sanitized).
Ignored when -NewGroupName is supplied.

.PARAMETER NewGroupName
Optional. Switch the role assignments to this explicit group name (sanitized via Format-RBAC4AppSafeName). Takes
precedence over -NewGroupPrefix.

.PARAMETER ScopeKind
Group (default), Recipients, Tag, or Filter - see New-RBAC4AppEntry. Group parameters apply to
Group only.

.PARAMETER AssignmentScope
How the role assignments are bound for -ScopeKind Group: RecipientGroupScope (default; directly to
the scope group, no management scope) or ManagementScope (a management scope whose filter selects
the group's members). Other scope kinds always use ManagementScope; requesting RecipientGroupScope
with them is an error.

.PARAMETER ManagementScopeName
Explicit management scope name. Cannot be combined with -ManagementScopePrefix. Ignored with
-AssignmentScope RecipientGroupScope.

.PARAMETER ManagementScopePrefix
Prefix of the generated management scope name. Default 'MSRAo1P'. Ignored with -AssignmentScope
RecipientGroupScope.

.PARAMETER ScopeRecipients
Mailboxes/UPNs for -ScopeKind Recipients.

.PARAMETER ScopeTagAttribute
CustomAttribute1..15 for -ScopeKind Tag. Default CustomAttribute1.

.PARAMETER ScopeTagValue
Value for -ScopeKind Tag. Defaults to the management scope name.

.PARAMETER ScopeFilter
Raw OPATH filter for -ScopeKind Filter.

.PARAMETER ChangeReference
Optional change or incident reference to persist in a local metadata file under
~\.EXORBACforAppManagement\<change>.yaml without changing Exchange Online object names.

.PARAMETER FailOnError
When set, a summary whose Errors is non-empty is still emitted, and one error record is also written
to the error stream (error id 'RBAC4AppOperationFailed', with the summary as its TargetObject).
Combine with -ErrorAction Stop (or $ErrorActionPreference = 'Stop') to make CI/CD scripts fail on
any per-item error. Without it, per-item errors are reported only in the summary's Errors property
(check `$result.Errors.Count -eq 0` in automation).

.EXAMPLE
Set-RBAC4AppEntry -RegisteredAppName 'Contoso Mail App' -Confirm:$false

Re-binds assignments that point at a management scope directly to the application's scope group.

.EXAMPLE
Set-RBAC4AppEntry -RegisteredAppName 'Contoso Mail App' -AssignmentScope ManagementScope -Confirm:$false

Moves assignments scoped directly to the group onto the 'MSRAo1P-ContosoMailApp' management scope.

.EXAMPLE
Set-RBAC4AppEntry -RegisteredAppName 'Contoso Mail App' -ScopeKind Recipients -ScopeRecipients 'alice@contoso.com'

Rewrites the application's management scope so it only covers alice@contoso.com.

.EXAMPLE
Set-RBAC4AppEntry -RegisteredAppName 'Contoso Mail App' -WhatIf -Verbose

Shows which missing components would be (re)created for the default Application Mail.Send setup,
without making changes.

.EXAMPLE
Set-RBAC4AppEntry -RegisteredAppName 'Contoso Mail App' -Members 'shared@contoso.com'

Ensures every component exists and adds shared@contoso.com to the scoped group if it is not already a
member.

.EXAMPLE
Set-RBAC4AppEntry -AppId '11111111-2222-3333-4444-555555555555' -NewGroupPrefix 'Um365Prod'

Re-scopes the application's role assignments onto the 'Um365Prod-...' group (creating it if needed).

.OUTPUTS
PSCustomObject

A summary object with the resolved identity, the current and target scope group names, management
scope state, a GroupChanged flag, LegacyGroupName (the pre-0.9.0 'UDLRAo1P-*' list that stopped the
run, else $null), which components were created, the requested/added members and the
final group membership (MembersFinal), and the role assignments partitioned into created /
re-scoped / unchanged, an overall IsValid flag, and any Warnings/Errors.

.NOTES
Requires a connected Exchange Online session only (Get-ServicePrincipal, Get-ConnectionInformation,
Get-UnifiedGroup, Get-UnifiedGroupLinks, Get-DistributionGroupMember, Get-Recipient,
Get-ManagementRoleAssignment, New-/Set-/Remove-ManagementRoleAssignment, Get-/New-/Set-ManagementScope, plus
the cmdlets used by the delegated New-RBAC4AppUnifiedGroup / Register-EXOServicePrincipal). No
Microsoft Graph session is needed. Reconcile companion to Test-RBAC4AppEntry and New-RBAC4AppEntry.
#>
function Set-RBAC4AppEntry {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType([pscustomobject])]
    param(
        # Resolve by displayName of an already-registered EXO service principal pointer, or the
        # display name to use when bootstrapping a never-before-seen one (with -AppId/-SpObjectId).
        [Parameter(Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [Alias('DisplayName','Name')]
        [ValidateNotNullOrEmpty()]
        [string] $RegisteredAppName,

        # Resolve by AppId (GUID) of an already-registered EXO service principal pointer, or part
        # of the bootstrap triple (with -SpObjectId/-RegisteredAppName) for a never-before-seen one.
        [Parameter(ValueFromPipelineByPropertyName)]
        [Alias('ClientId','ApplicationId')]
        [ValidatePattern('^[0-9a-fA-F]{8}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{12}$')]
        [string] $AppId,

        # Resolve by Service Principal ObjectId (GUID) of an already-registered EXO service
        # principal pointer, or part of the bootstrap triple (with -AppId/-RegisteredAppName).
        [Parameter(ValueFromPipelineByPropertyName)]
        [Alias('Id','ObjectId','ServicePrincipalId')]
        [ValidatePattern('^[0-9a-fA-F]{8}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{12}$')]
        [string] $SpObjectId,

        [Parameter(Position = 1)]
        [ValidateNotNullOrEmpty()]
        [string[]] $Role = @('Application Mail.Send'),

        [Parameter(Position = 2)]
        [string[]] $Members,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string[]] $ManagedBy = @('GraphAPI-Dummy-owner'),

        [Parameter()]
        [string] $GroupPrefix = $null,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string] $AccessGroupName,

        [Parameter()]
        [ValidateSet('CloudMailEnabledSecurityGroup', 'DistributionList', 'M365Group', 'HybridMailEnabledSecurityGroup', 'MailEnabledSecurityGroup')]
        [string] $AccessGroupType = 'CloudMailEnabledSecurityGroup',

        [Parameter()]
        [string] $BootstrapMember = 'GraphAPI-Dummy',

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string] $NewGroupPrefix,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string] $NewGroupName,

        [Parameter()]
        [ValidateSet('Group', 'Recipients', 'Tag', 'Filter')]
        [string] $ScopeKind = 'Group',

        [Parameter()]
        [ValidateSet('RecipientGroupScope', 'ManagementScope')]
        [string] $AssignmentScope = 'RecipientGroupScope',

        [Parameter()]
        [ValidateLength(1, 64)]
        [string] $ManagementScopeName,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string] $ManagementScopePrefix = $script:RBAC4AppDefaultManagementScopePrefix,

        [Parameter()]
        [string[]] $ScopeRecipients,

        [Parameter()]
        [ValidatePattern('^CustomAttribute([1-9]|1[0-5])$')]
        [string] $ScopeTagAttribute = 'CustomAttribute1',

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string] $ScopeTagValue,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string] $ScopeFilter,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string] $ChangeReference,

        [Parameter()]
        [switch] $FailOnError
    )

    begin {
        $shortRoleMap = Get-AppRoleMap

        $tenantid = $null
        try { $tenantid = Get-ConnectionInformation -ErrorAction Stop | Select-Object -First 1 -ExpandProperty TenantId }
        catch { Write-Verbose -Message "Could not read tenant id from Get-ConnectionInformation: $($_.Exception.Message)" }
    }

    process {
        if (-not $PSBoundParameters.ContainsKey('RegisteredAppName') -and
            -not $PSBoundParameters.ContainsKey('AppId') -and
            -not $PSBoundParameters.ContainsKey('SpObjectId')) {
            throw "One of -RegisteredAppName, -AppId, or -SpObjectId must be supplied."
        }
        if ($PSBoundParameters.ContainsKey('ManagementScopeName') -and $PSBoundParameters.ContainsKey('ManagementScopePrefix')) {
            throw "Parameters -ManagementScopeName and -ManagementScopePrefix cannot be used together."
        }
        if ($ScopeKind -eq 'Recipients' -and -not $ScopeRecipients) {
            throw "-ScopeRecipients is required when -ScopeKind is Recipients."
        }
        if ($ScopeKind -eq 'Filter' -and -not $ScopeFilter) {
            throw "-ScopeFilter is required when -ScopeKind is Filter."
        }

        $rolesNormalized = @(Resolve-RBAC4AppRoleList -Role $Role)

        $assignmentScopeInfo = Resolve-RBAC4AppAssignmentScope -ScopeKind $ScopeKind -AssignmentScope $AssignmentScope -BoundParameters $PSBoundParameters
        $AssignmentScope = $assignmentScopeInfo.AssignmentScope
        $isDirectGroup = $AssignmentScope -eq 'RecipientGroupScope'

        $AccessGroupType = ConvertTo-RBAC4AppAccessGroupType -AccessGroupType $AccessGroupType
        if (-not $PSBoundParameters.ContainsKey('GroupPrefix')) {
            $GroupPrefix = Get-RBAC4AppDefaultGroupPrefix -AccessGroupType $AccessGroupType
        }

        $result = [ordered]@{
            ParameterSet              = $null
            IdentityInput             = $null
            ResolvedDisplay           = $null
            AppId                     = $null
            SpObjectId                = $null
            TenantId                  = $tenantid
            ScopeKind                 = $ScopeKind
            AssignmentScope           = $AssignmentScope
            ManagementScopeName       = $null
            ManagementScopeFilter     = $null
            ManagementScopeExisted    = $false
            ManagementScopeCreated    = $false
            ManagementScopeUpdated    = $false
            AccessGroupType           = if ($ScopeKind -eq 'Group') { $AccessGroupType } else { $null }
            CurrentGroupName          = $null
            TargetGroupName           = $null
            GroupChanged              = $false
            LegacyGroupName           = $null
            ScopeGroupExisted         = $false
            ScopeGroupCreated         = $false
            SendRestricted            = $null
            SendRestrictionApplied    = $false
            ExoServicePrincipalName   = $null
            ExoServicePrincipalExisted = $false
            ExoServicePrincipalCreated = $false
            MembersRequested          = @()
            MembersAdded              = @()
            MembersAlreadyPresent     = @()
            MembersFinal              = @()
            FilteredMembers           = @()
            ChangeReference           = if ($PSBoundParameters.ContainsKey('ChangeReference')) { $ChangeReference } else { $null }
            ChangeReferencePath       = $null
            RolesNormalized           = @()
            RoleAssignmentsCreated    = @()
            RoleAssignmentsRescoped   = @()
            RoleAssignmentsUnchanged  = @()
            RoleAssignmentsDisabled   = @()
            IsValid                   = $false
            Warnings                  = @()
            Errors                    = @()
        }

        try {
            # --- Fail before changing anything when the role-gated EXO cmdlets are missing
            # (typically the Exchange Administrator role is not activated in PIM).
            Assert-RBAC4AppExoCommand -Name 'Get-ServicePrincipal', 'New-ManagementRoleAssignment'

            # --- Resolve the service principal against the Exchange Online service principal
            # pointer already registered via Register-EXOServicePrincipal, New-RBAC4AppEntry, or
            # Invoke-RBAC4AppConfig. Preference order when more than one identifier is supplied:
            # SpObjectId, then AppId, then RegisteredAppName.
            $sp = $null
            if ($PSBoundParameters.ContainsKey('SpObjectId')) {
                $result.ParameterSet  = 'BySpObjectId'
                $result.IdentityInput = $SpObjectId
                $sp = Resolve-RBAC4AppServicePrincipal -SpObjectId $SpObjectId
            }
            elseif ($PSBoundParameters.ContainsKey('AppId')) {
                $result.ParameterSet  = 'ByAppId'
                $result.IdentityInput = $AppId
                $sp = Resolve-RBAC4AppServicePrincipal -AppId $AppId
            }
            else {
                $result.ParameterSet  = 'ByName'
                $result.IdentityInput = $RegisteredAppName
                $sp = Resolve-RBAC4AppServicePrincipal -DisplayName $RegisteredAppName
            }

            if (-not $sp) {
                # --- Never registered in Exchange Online yet: bootstrap it, but only if the caller
                # supplied everything New-ServicePrincipal needs (AppId + SpObjectId + a display
                # name). Neither can be derived from the other without Microsoft Graph.
                if ($AppId -and $SpObjectId -and $RegisteredAppName) {
                    Write-Verbose -Message "No existing Exchange Online service principal matched; registering a new one from the supplied -AppId/-SpObjectId/-RegisteredAppName."
                    $sp = [pscustomobject]@{ AppId = $AppId; Id = $SpObjectId; DisplayName = $RegisteredAppName }
                }
                else {
                    throw "No Exchange Online service principal found matching the supplied identity, and there is not enough information to register one. Supply -AppId, -SpObjectId, and -RegisteredAppName together to register a never-before-seen application, or provision it first with New-RBAC4AppConfig + Invoke-RBAC4AppConfig."
                }
            }

            $result.ResolvedDisplay = $sp.DisplayName
            $result.AppId           = $sp.AppId
            $result.SpObjectId      = $sp.Id

            foreach ($ignoredMsg in @(Get-RBAC4AppScopeKindWarning -ScopeKind $ScopeKind -BoundParameters $PSBoundParameters) + @($assignmentScopeInfo.Warnings)) {
                $result.Warnings += $ignoredMsg
                Write-Warning -Message $ignoredMsg
            }

            $result.RolesNormalized = $rolesNormalized
            $scopeName = Get-RBAC4AppManagementScopeName -DisplayName $sp.DisplayName -Prefix $ManagementScopePrefix -Name $ManagementScopeName -AppId $sp.AppId

            $group = $null
            $currentGroup = $null
            $targetGroup = $null
            $currentIsGenerated = $false
            $groupIsGenerated = $false
            if ($ScopeKind -eq 'Group') {
                # --- Determine the current and target scope group names (same name rule as New-RBAC4AppEntry).
                # A HybridMailEnabledSecurityGroup is on-prem/hybrid-synced: its name is referenced, never generated.
                if ($PSBoundParameters.ContainsKey('AccessGroupName')) {
                    $identity = Resolve-RBAC4AppScopeGroupIdentity -AccessGroupType $AccessGroupType -Name $AccessGroupName
                    $currentGroup = $identity.Name
                    $currentIsGenerated = $identity.Changed
                }
                elseif ($AccessGroupType -eq 'HybridMailEnabledSecurityGroup') {
                    throw "-AccessGroupName is required when -AccessGroupType is HybridMailEnabledSecurityGroup."
                }
                else {
                    $currentIsGenerated = $true
                    $currentGroup = Get-RBAC4AppScopeGroupName -Prefix $GroupPrefix -DisplayName $sp.DisplayName -AppId $sp.AppId
                }

                # --- Pre-0.9.0 guard: relying on today's default (CloudMailEnabledSecurityGroup) for an
                # app that still has its pre-0.9.0 'UDLRAo1P-*' list would create a new 'USRACo1P-*'
                # group and re-scope its role assignments onto it - stop and change nothing.
                $legacyGroup = Get-RBAC4AppLegacyScopeGroupName -BoundParameters $PSBoundParameters -AccessGroupType $AccessGroupType -CurrentGroupName $currentGroup -DisplayName $sp.DisplayName -AppId $sp.AppId
                if ($legacyGroup) {
                    $result.LegacyGroupName = $legacyGroup
                    $result.CurrentGroupName = $currentGroup
                    throw ("Scope group '{0}' (a DistributionList, the default before 0.9.0) exists for this application but '{1}' does not; nothing was changed. Pass -AccessGroupType DistributionList to reconcile the existing list, or -AccessGroupType CloudMailEnabledSecurityGroup explicitly to create '{1}' and move the role assignments onto it." -f $legacyGroup, $currentGroup)
                }

                if ($PSBoundParameters.ContainsKey('NewGroupName')) {
                    $identity = Resolve-RBAC4AppScopeGroupIdentity -AccessGroupType $AccessGroupType -Name $NewGroupName
                    $targetGroup = $identity.Name
                    $groupIsGenerated = $identity.Changed
                }
                elseif ($PSBoundParameters.ContainsKey('NewGroupPrefix')) {
                    if ($AccessGroupType -eq 'HybridMailEnabledSecurityGroup') {
                        throw "-NewGroupPrefix cannot be used with -AccessGroupType HybridMailEnabledSecurityGroup; on-prem/hybrid-synced group names are referenced, not generated. Use -NewGroupName with an existing group."
                    }
                    $groupIsGenerated = $true
                    $targetGroup = Get-RBAC4AppScopeGroupName -Prefix $NewGroupPrefix -DisplayName $sp.DisplayName -AppId $sp.AppId
                }
                else {
                    $targetGroup = $currentGroup
                    $groupIsGenerated = $currentIsGenerated
                }
                $result.CurrentGroupName = $currentGroup
                $result.TargetGroupName  = $targetGroup
                $result.GroupChanged     = ($targetGroup -ne $currentGroup)
            }

            # --- Stop before any change when a generated name already belongs to another application.
            # Without this, re-scoping by name would move that application's assignment.
            $collisionArgs = @{
                Application    = $sp
                AssignmentName = @(foreach ($r in $rolesNormalized) {
                        Get-RBAC4AppRoleAssignmentName -ShortRoleName $shortRoleMap[$r] -DisplayName $sp.DisplayName -AppId $sp.AppId
                    })
            }
            if ($groupIsGenerated) { $collisionArgs.GroupName = $targetGroup }
            if (-not $ManagementScopeName -and ($groupIsGenerated -or -not $isDirectGroup)) { $collisionArgs.ManagementScopeName = $scopeName }
            Assert-RBAC4AppNoNameCollision @collisionArgs

            if ($ScopeKind -eq 'Group') {
                # --- Ensure the target scope group exists (delegated to New-RBAC4AppScopeGroup; read per type).
                $group = Get-RBAC4AppScopeGroup -AccessGroupType $AccessGroupType -Name $targetGroup
                if ($group -and $AccessGroupType -eq 'HybridMailEnabledSecurityGroup' -and
                    ([string]$group.RecipientTypeDetails -notin $script:RBAC4AppSecurityGroupRecipientTypes)) {
                    throw "Recipient '$targetGroup' was found, but is of type '$([string]$group.RecipientTypeDetails)'. -AccessGroupType HybridMailEnabledSecurityGroup requires a mail-enabled security group ($($script:RBAC4AppSecurityGroupRecipientTypes -join ' or '))."
                }
                $result.ScopeGroupExisted = [bool]$group
                if (-not $group) {
                    if ($AccessGroupType -eq 'HybridMailEnabledSecurityGroup') {
                        # On-prem/hybrid-synced groups cannot be created in the cloud.
                        $result.Errors += "HybridMailEnabledSecurityGroup '$targetGroup' does not exist and cannot be created (it is mastered on-premises)."
                    }
                    elseif ($PSCmdlet.ShouldProcess($targetGroup, "Create $AccessGroupType")) {
                        $scopeGroupParams = @{
                            AccessGroupType = $AccessGroupType
                            Name            = $targetGroup
                            ManagedBy       = $ManagedBy
                            BootstrapMember = $BootstrapMember
                            WarningVariable = 'ugWarnings'
                        }
                        if ($PSBoundParameters.ContainsKey('ChangeReference')) { $scopeGroupParams['ChangeReference'] = $ChangeReference }
                        $ugResult = New-RBAC4AppScopeGroup @scopeGroupParams
                        foreach ($w in $ugWarnings) {
                            if ([string]$w.Message -like '*already exists*' -or [string]$w.Message -like '*send restriction*') { $result.Warnings += [string]$w.Message }
                        }
                        if ($ugResult) {
                            $result.ScopeGroupCreated = $true
                            $result.SendRestricted = $ugResult.SendRestricted
                            $group = $ugResult.Group
                            $result.ChangeReferencePath = $ugResult.ChangeReferencePath
                        }
                    }
                }
                elseif ($AccessGroupType -in $script:RBAC4AppCreatableGroupTypes) {
                    # --- Send restriction (module-managed groups only; never a hybrid group): an
                    # existing group that can still receive mail is restricted to its owner(s).
                    $result.SendRestricted = Test-RBAC4AppScopeGroupSendRestriction -Group $group
                    if ($result.SendRestricted -eq $false) {
                        $restriction = Set-RBAC4AppScopeGroupSendRestriction -AccessGroupType $AccessGroupType -Name $targetGroup -ManagedBy $ManagedBy
                        $result.Warnings += @($restriction.Warnings)
                        $result.SendRestricted = $restriction.SendRestricted
                        $result.SendRestrictionApplied = $restriction.SendRestricted
                    }
                }
            }

            if ($PSBoundParameters.ContainsKey('ChangeReference')) {
                if ($group -and $result.ScopeGroupExisted) {
                    $result.ChangeReferencePath = Save-RBAC4AppChangeReferenceRecord -ChangeReference $ChangeReference -Source $MyInvocation.MyCommand.Name -AccessGroupType $AccessGroupType -ScopeGroupName $targetGroup -ApplicationName $sp.DisplayName -AppId $sp.AppId -SpObjectId $sp.Id
                }
            }

            # --- Ensure the Exchange Online service principal pointer (matched by AppId, ObjectId, then name).
            $exoSpDisplay = "{0}_SP" -f $sp.DisplayName
            $result.ExoServicePrincipalName = $exoSpDisplay
            $exoSp = @(Get-ServicePrincipal -ErrorAction SilentlyContinue) |
                Where-Object { $_ -and (($_.AppId -eq $sp.AppId) -or ($_.ObjectId -eq $sp.Id) -or ($_.DisplayName -eq $exoSpDisplay)) } |
                Select-Object -First 1
            if ($exoSp) {
                $result.ExoServicePrincipalExisted = $true
            }
            elseif ($PSCmdlet.ShouldProcess($exoSpDisplay, 'Create Exchange Online service principal')) {
                $null = Register-EXOServicePrincipal -AppId $sp.AppId -ObjectId $sp.Id -DisplayName $exoSpDisplay
                $result.ExoServicePrincipalCreated = $true
            }

            if ($ScopeKind -eq 'Group') {
                # --- Read the target scope group's current membership once (all types, read-only): used for
                # the "already present" check below and to seed MembersFinal, reused rather than
                # re-queried after any additions (EXO reads can lag writes).
                $existingLinks = if ($AccessGroupType -eq 'M365Group') {
                    @(Get-UnifiedGroupLinks -Identity $targetGroup -LinkType Members -ResultSize Unlimited -ErrorAction SilentlyContinue)
                }
                else {
                    @(Get-DistributionGroupMember -Identity $targetGroup -ResultSize Unlimited -ErrorAction SilentlyContinue)
                }
                $existingMemberIdentities = @($existingLinks | ForEach-Object {
                        if ($_.PrimarySmtpAddress) { [string]$_.PrimarySmtpAddress } else { [string]$_.Name }
                    } | Where-Object { $_ } | Select-Object -Unique)

                # --- HybridMailEnabledSecurityGroup is on-prem/hybrid-synced: it is never created or modified
                # here, so warn about any group-modifying parameter that was requested but ignored.
                if ($AccessGroupType -eq 'HybridMailEnabledSecurityGroup') {
                    if ($ManagedBy -and (@($ManagedBy) -join ',') -ne 'GraphAPI-Dummy-owner') {
                        $skipOwnerMsg = "Ownership of HybridMailEnabledSecurityGroup '$targetGroup' is managed on-premises; -ManagedBy was ignored."
                        $result.Warnings += $skipOwnerMsg
                        Write-Warning -Message $skipOwnerMsg
                    }
                    if ($BootstrapMember -and $BootstrapMember -ne 'GraphAPI-Dummy') {
                        $skipBootstrapMsg = "Initial membership of HybridMailEnabledSecurityGroup '$targetGroup' is managed on-premises; -BootstrapMember was ignored."
                        $result.Warnings += $skipBootstrapMsg
                        Write-Warning -Message $skipBootstrapMsg
                    }
                }

                # --- Members (additive): add any requested member not already in the target scope group.
                # Skipped for HybridMailEnabledSecurityGroup: membership is mastered on-premises.
                if ($PSBoundParameters.ContainsKey('Members') -and $AccessGroupType -eq 'HybridMailEnabledSecurityGroup') {
                    $result.MembersRequested = @($Members | Where-Object { $_ })
                    $skipMembersMsg = "Membership of HybridMailEnabledSecurityGroup '$targetGroup' is managed on-premises; -Members was ignored."
                    $result.Warnings += $skipMembersMsg
                    Write-Warning -Message $skipMembersMsg
                }
                elseif ($PSBoundParameters.ContainsKey('Members')) {
                    $requested = @($Members | Where-Object { $_ })
                    $result.MembersRequested = $requested

                    $currentUserUpn = $null
                    try { $currentUserUpn = Get-ConnectionInformation -ErrorAction Stop | Select-Object -First 1 -ExpandProperty UserPrincipalName }
                    catch {
                        $result.Warnings += "Could not retrieve current connection user via Get-ConnectionInformation; connection user filtering will be skipped. Error: $($_.Exception.Message)"
                    }

                    $linkAddresses = @($existingLinks | ForEach-Object { [string]$_.PrimarySmtpAddress; [string]$_.Name } | Where-Object { $_ })

                    foreach ($member in $requested) {
                        if ($currentUserUpn -and ($member -ieq $currentUserUpn)) {
                            $result.FilteredMembers += [string]$member
                            $filterWarning = "Current connection user '$currentUserUpn' was found in the members list and has been filtered out."
                            $result.Warnings += $filterWarning
                            Write-Warning -Message $filterWarning
                            continue
                        }

                        $rec = Get-Recipient -Identity $member -ErrorAction SilentlyContinue
                        if (-not $rec) {
                            $result.Warnings += "Recipient not found for '$member' (skipped)."
                            continue
                        }
                        $needle = [string]$rec.PrimarySmtpAddress

                        if (($linkAddresses -contains $needle) -or ($linkAddresses -contains [string]$rec.Name)) {
                            $result.MembersAlreadyPresent += $needle
                            continue
                        }

                        if ($PSCmdlet.ShouldProcess("$AccessGroupType $targetGroup", "Add member $needle")) {
                            # One failed member is recorded and must not stop the others or the role assignments.
                            try {
                                $outcome = Add-RBAC4AppScopeGroupMember -AccessGroupType $AccessGroupType -GroupName $targetGroup -Member $needle
                                if ($outcome -eq 'AlreadyPresent') { $result.MembersAlreadyPresent += $needle }
                                else { $result.MembersAdded += $needle }
                                $linkAddresses += $needle
                            }
                            catch {
                                $result.Errors += "Failed to add member '$needle' to '$targetGroup': $($_.Exception.Message)"
                            }
                        }
                    }
                }

                $result.MembersFinal = @($existingMemberIdentities + $result.MembersAlreadyPresent + $result.MembersAdded | Select-Object -Unique)
            }

            # --- ManagementScope: ensure the management scope exists with the desired filter (created
            # when missing, updated when its filter drifted - e.g. after a group change). Same name
            # across group changes: the scope is re-pointed rather than the assignments re-created.
            $scopeOk = $false
            if ($isDirectGroup) {
                # Direct group binding needs no management scope; the assignments can only be bound
                # once the target group exists (or would, under -WhatIf).
                $scopeOk = [bool]$group
            }
            else {
                $result.ManagementScopeName = $scopeName
                try {
                    $groupDn = if ($group) { [string]$group.DistinguishedName } else { $null }
                    $filterArgs = @{
                        ScopeKind              = $ScopeKind
                        GroupIdentity          = $targetGroup
                        GroupDistinguishedName = $groupDn
                        Recipients             = $ScopeRecipients
                        TagAttribute           = $ScopeTagAttribute
                        TagValue               = if ($ScopeTagValue) { $ScopeTagValue } else { $scopeName }
                        Filter                 = $ScopeFilter
                        AllowUnresolved        = ($ScopeKind -eq 'Group' -and [bool]$WhatIfPreference)
                    }
                    $scopeFilterText = ConvertTo-RBAC4AppRecipientFilter @filterArgs
                    $result.ManagementScopeFilter = $scopeFilterText
                    $scopeResult = New-RBAC4AppManagementScope -Name $scopeName -RecipientRestrictionFilter $scopeFilterText
                    $result.ManagementScopeExisted = [bool]$scopeResult.AlreadyExisted
                    $result.ManagementScopeCreated = [bool]$scopeResult.Created
                    $result.ManagementScopeUpdated = [bool]$scopeResult.FilterUpdated
                    $filterInSync = Test-RBAC4AppRecipientFilterEqual -Reference $scopeResult.PreviousFilter -Difference $scopeFilterText
                    $scopeOk = $result.ManagementScopeCreated -or $result.ManagementScopeUpdated -or
                        ($result.ManagementScopeExisted -and $filterInSync)
                }
                catch {
                    $result.Errors += "Failed to reconcile management scope '$scopeName': $($_.Exception.Message)"
                }
            }
            $bindingTarget = if ($isDirectGroup) { "group '$targetGroup'" } else { "management scope '$scopeName'" }

            # --- Role assignments: ensure one per role, bound to the target group or management scope.
            $rolesAllSatisfied = $true
            foreach ($roleItem in $rolesNormalized) {
                $shortRoleName = $shortRoleMap[$roleItem]
                $rbacName = Get-RBAC4AppRoleAssignmentName -ShortRoleName $shortRoleName -DisplayName $sp.DisplayName -AppId $sp.AppId

                try {
                    $existing = Get-ManagementRoleAssignment -Identity $rbacName -ErrorAction SilentlyContinue | Select-Object -First 1
                    # Direct binding classifies against the target group, so an assignment still on the
                    # current group after -NewGroupName/-NewGroupPrefix counts as bound elsewhere.
                    $scopeState = if ($existing) {
                        Get-RBAC4AppAssignmentScopeState -Assignment $existing -ManagementScopeName $scopeName -LegacyGroupName $(if ($isDirectGroup) { $targetGroup } else { $currentGroup })
                    }
                    $targetState = if ($isDirectGroup) { 'LegacyGroup' } else { 'Target' }

                    if ($existing -and $false -eq $existing.Enabled) {
                        # Someone switched this access off. Leave it alone: re-scoping can fall back to
                        # remove + recreate, which would switch it on again.
                        $disabledMsg = "Role assignment '$rbacName' is disabled and was left unchanged. To use it, run Set-ManagementRoleAssignment -Identity '$rbacName' -Enabled `$true, then re-run Set-RBAC4AppEntry."
                        $result.Warnings += $disabledMsg
                        Write-Warning -Message $disabledMsg
                        $result.RoleAssignmentsDisabled += $rbacName
                        $rolesAllSatisfied = $false
                    }
                    elseif ($existing -and $scopeState.State -eq $targetState) {
                        # Already in desired state.
                        $result.RoleAssignmentsUnchanged += $rbacName
                    }
                    elseif (-not $scopeOk -and -not $WhatIfPreference) {
                        $result.Warnings += "Role assignment '$rbacName' was not reconciled because $bindingTarget is not in the desired state."
                        $rolesAllSatisfied = $false
                    }
                    elseif ($existing) {
                        # Exists but bound elsewhere (the other binding model, another group, or another
                        # scope): re-point it in place; fall back to remove+recreate.
                        $scopeArgs = if ($isDirectGroup) { @{ RecipientGroupScope = $targetGroup } } else { @{ CustomResourceScope = $scopeName } }
                        $action = "Re-scope role '$roleItem' for App '$($sp.DisplayName)' from '$($scopeState.CurrentScope)' to $bindingTarget"
                        if ($PSCmdlet.ShouldProcess($rbacName, $action)) {
                            try {
                                Set-ManagementRoleAssignment -Identity $rbacName @scopeArgs -Confirm:$false -ErrorAction Stop
                            }
                            catch {
                                # Remove + recreate interrupts the application's access, so only when
                                # Exchange Online cannot change the scope in place. Any other failure
                                # (throttling, lost session) leaves the assignment as it is.
                                $unsupported = $_.Exception -is [System.Management.Automation.ParameterBindingException] -or
                                    $_.Exception.Message -match "not supported|unsupported|isn.t supported|can.t be (changed|modified)|cannot be (changed|modified)"
                                if (-not $unsupported) { throw "could not re-scope it; it was left unchanged. $($_.Exception.Message)" }
                                Write-Verbose -Message ("Set-ManagementRoleAssignment failed for '{0}' ({1}); removing and recreating it." -f $rbacName, $_.Exception.Message)
                                Update-RBAC4AppRoleAssignmentScope -Assignment $existing -App $sp.Id -Role $roleItem -ScopeArgument $scopeArgs
                            }
                            $result.RoleAssignmentsRescoped += $rbacName
                        }
                        else {
                            $rolesAllSatisfied = $false
                        }
                    }
                    else {
                        # Missing: create.
                        $scopeArgs = if ($isDirectGroup) { @{ RecipientGroupScope = $targetGroup } } else { @{ CustomResourceScope = $scopeName } }
                        $action = "Assign '$roleItem' to App '$($sp.DisplayName)' scoped to $bindingTarget"
                        if ($PSCmdlet.ShouldProcess($rbacName, $action)) {
                            $null = New-ManagementRoleAssignment -App $sp.Id -Role $roleItem @scopeArgs -Name $rbacName -ErrorAction Stop
                            $result.RoleAssignmentsCreated += $rbacName
                        }
                        else {
                            $rolesAllSatisfied = $false
                        }
                    }
                }
                catch {
                    $result.Errors += "Failed to reconcile role assignment '$rbacName' ($roleItem): $($_.Exception.Message)"
                    $rolesAllSatisfied = $false
                }
            }

            # IsValid: every component is present after this run (true unchanged state, or actually applied).
            $groupOk = ($ScopeKind -ne 'Group') -or $result.ScopeGroupExisted -or $result.ScopeGroupCreated
            $exoOk   = $result.ExoServicePrincipalExisted -or $result.ExoServicePrincipalCreated
            $result.IsValid = ($result.Errors.Count -eq 0) -and $groupOk -and $exoOk -and $scopeOk -and $rolesAllSatisfied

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
