#requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'EXORBACforAppManagement' 'EXORBACforAppManagement.psd1') -Force

    # Global stubs for the external EXO cmdlets so Pester can mock them in the module scope
    # without the real ExchangeOnlineManagement module installed. They must be global so the
    # module's session state (a child of global) can resolve them. No Microsoft Graph stubs are
    # needed: SP resolution goes through Get-ServicePrincipal (EXO) only.
    function global:Get-ConnectionInformation { }
    function global:Get-UnifiedGroup { }
    function global:Get-UnifiedGroupLinks { }
    function global:New-UnifiedGroup { }
    function global:Set-UnifiedGroup { }
    function global:Add-UnifiedGroupLinks { }
    function global:New-ServicePrincipal { }
    function global:Get-ServicePrincipal { }
    function global:Get-Recipient { param($Identity, $RecipientPreviewFilter, $ResultSize) }
    function global:New-ManagementRoleAssignment { param($App, $Role, $CustomResourceScope, $RecipientGroupScope, $Name) }
    function global:Get-ManagementRoleAssignment { param($Identity, $Role) }
    function global:Get-DistributionGroupMember { }
    function global:Add-DistributionGroupMember { param($Identity, $Member, [switch]$BypassSecurityGroupManagerCheck) }
    function global:Get-DistributionGroup { }
    function global:Get-ManagementScope { param($Identity) }
    function global:New-ManagementScope { param($Name, $RecipientRestrictionFilter) }
    function global:Set-ManagementScope { param($Identity, $RecipientRestrictionFilter) }

    # Shape returned by Get-ServicePrincipal (EXO): the pointer's own DisplayName carries the
    # "_SP" suffix and the object id property is ObjectId (not Id).
    $script:ExoSp = [pscustomobject]@{
        DisplayName = 'Contoso_SP'
        AppId       = '11111111-1111-1111-1111-111111111111'
        ObjectId    = '22222222-2222-2222-2222-222222222222'
    }
}

AfterAll {
    Remove-Module EXORBACforAppManagement -Force -ErrorAction SilentlyContinue
    foreach ($n in 'Get-ConnectionInformation','Get-UnifiedGroup','Get-UnifiedGroupLinks','New-UnifiedGroup','Set-UnifiedGroup','Add-UnifiedGroupLinks','New-ServicePrincipal','Get-ServicePrincipal','Get-Recipient','New-ManagementRoleAssignment','Get-ManagementRoleAssignment','Get-DistributionGroupMember','Add-DistributionGroupMember','Get-DistributionGroup','Get-ManagementScope','New-ManagementScope','Set-ManagementScope') {
        Remove-Item "Function:\global:$n" -ErrorAction SilentlyContinue
    }
}

Describe 'New-RBAC4AppEntry SP resolution' {
    BeforeEach {
        Mock -ModuleName EXORBACforAppManagement Get-ConnectionInformation { [pscustomobject]@{ TenantId = 'tenant-1'; UserPrincipalName = 'admin@contoso.com' } }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementScope { }
        Mock -ModuleName EXORBACforAppManagement New-ManagementScope { [pscustomobject]@{ Name = $Name; RecipientFilter = $RecipientRestrictionFilter } }
        Mock -ModuleName EXORBACforAppManagement Set-ManagementScope { }
    }

    It 'throws when none of -RegisteredAppName, -AppId, or -SpObjectId is supplied' {
        { New-RBAC4AppEntry -WhatIf } | Should -Throw '*must be supplied*'
    }

    It 'records an error when no EXO service principal matches the AppId and there is not enough information to register one' {
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { @() }

        $r = New-RBAC4AppEntry -AppId '33333333-3333-3333-3333-333333333333' -WhatIf
        $r.Errors -join ';' | Should -Match 'not enough information to register one'
    }

    It 'records an error when the display name is ambiguous' {
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal {
            @(
                [pscustomobject]@{ DisplayName = 'dup_SP'; AppId = '66666666-6666-6666-6666-666666666666'; ObjectId = '77777777-7777-7777-7777-777777777777' },
                [pscustomobject]@{ DisplayName = 'dup_SP'; AppId = '88888888-8888-8888-8888-888888888888'; ObjectId = '99999999-9999-9999-9999-999999999999' }
            )
        }

        $r = New-RBAC4AppEntry -RegisteredAppName 'dup' -WhatIf
        $r.Errors -join ';' | Should -Match 'Ambiguous'
    }

    It 'bootstraps a never-before-registered service principal when AppId, SpObjectId, and RegisteredAppName are all supplied' {
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { @() }
        Mock -ModuleName EXORBACforAppManagement New-RBAC4AppUnifiedGroup {
            [pscustomobject]@{ OwnerRequested = @('owner@contoso.com'); OwnerAdded = @('owner@contoso.com'); Group = [pscustomobject]@{ DistinguishedName = 'CN=g,OU=contoso,DC=prod' } }
        }
        Mock -ModuleName EXORBACforAppManagement Get-UnifiedGroup { [pscustomobject]@{ DisplayName = 'g'; Identity = 'g'; ManagedBy = @() } }
        Mock -ModuleName EXORBACforAppManagement Get-UnifiedGroupLinks { @() }
        Mock -ModuleName EXORBACforAppManagement Register-EXOServicePrincipal { }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { }
        Mock -ModuleName EXORBACforAppManagement New-ManagementRoleAssignment { }
        Mock -ModuleName EXORBACforAppManagement Export-Clixml { }

        $r = New-RBAC4AppEntry -RegisteredAppName 'NewApp' -AppId '44444444-4444-4444-4444-444444444444' -SpObjectId '55555555-5555-5555-5555-555555555555' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1' -Role 'Mail.Send' -Confirm:$false

        $r.Errors | Should -BeNullOrEmpty
        $r.ResolvedDisplay | Should -Be 'NewApp'
        $r.AppId | Should -Be '44444444-4444-4444-4444-444444444444'
        $r.SpObjectId | Should -Be '55555555-5555-5555-5555-555555555555'
    }
}

Describe 'New-RBAC4AppEntry -WhatIf' {
    BeforeEach {
        Mock -ModuleName EXORBACforAppManagement Get-ConnectionInformation { [pscustomobject]@{ TenantId = 'tenant-1'; UserPrincipalName = 'admin@contoso.com' } }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementScope { }
        Mock -ModuleName EXORBACforAppManagement New-ManagementScope { [pscustomobject]@{ Name = $Name; RecipientFilter = $RecipientRestrictionFilter } }
        Mock -ModuleName EXORBACforAppManagement Set-ManagementScope { }
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { @($script:ExoSp) }
        Mock -ModuleName EXORBACforAppManagement New-RBAC4AppUnifiedGroup {
            [pscustomobject]@{ OwnerRequested = @('owner@contoso.com'); OwnerAdded = @('owner@contoso.com'); Group = [pscustomobject]@{ DistinguishedName = 'CN=g,OU=contoso,DC=prod' } }
        }
        Mock -ModuleName EXORBACforAppManagement Get-UnifiedGroup { [pscustomobject]@{ DisplayName = 'g'; Identity = 'g'; ManagedBy = @() } }
        Mock -ModuleName EXORBACforAppManagement Get-UnifiedGroupLinks { @() }
        Mock -ModuleName EXORBACforAppManagement Get-Recipient { [pscustomobject]@{ PrimarySmtpAddress = 'shared@contoso.com' } }
        Mock -ModuleName EXORBACforAppManagement New-UnifiedGroup { }
        Mock -ModuleName EXORBACforAppManagement Add-UnifiedGroupLinks { }
        Mock -ModuleName EXORBACforAppManagement New-ServicePrincipal { }
        Mock -ModuleName EXORBACforAppManagement New-ManagementRoleAssignment { }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { }
        Mock -ModuleName EXORBACforAppManagement Export-Clixml { }
    }

    It 'normalizes the role and builds the assignment name' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1' -Members 'shared@contoso.com' -Role 'Mail.Send' -WhatIf
        $r.RolesNormalized | Should -Contain 'Application Mail.Send'
        $r.RoleAssignmentsName[0] | Should -BeLike 'AppMailSend-*'
    }

    It 'reports the requested and added Unified Group owner' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1' -ManagedBy 'owner@contoso.com' -Role 'Mail.Send' -WhatIf
        $r.PSObject.Properties.Name | Should -Contain 'OwnerRequested'
        $r.PSObject.Properties.Name | Should -Contain 'OwnerAdded'
        $r.OwnerRequested | Should -Be @('owner@contoso.com')
    }

    It 'passes multiple -ManagedBy owners through to New-RBAC4AppUnifiedGroup' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1' -ManagedBy 'owner1@contoso.com', 'owner2@contoso.com' -Role 'Mail.Send' -WhatIf
        $r.Errors | Should -BeNullOrEmpty
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-RBAC4AppUnifiedGroup -Times 1 -ParameterFilter {
            (Compare-Object $ManagedBy @('owner1@contoso.com', 'owner2@contoso.com')).Count -eq 0
        }
    }

    It 'passes ChangeReference through to the scope group helper' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1' -ChangeReference 'CHG123456' -Role 'Mail.Send' -WhatIf
        $r.ChangeReference | Should -Be 'CHG123456'
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-RBAC4AppUnifiedGroup -Times 1 -ParameterFilter {
            $ChangeReference -eq 'CHG123456'
        }
    }

    It 'uses AccessGroupName as the Unified Group scope' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -AccessGroupName 'RBAC-AppScope-Contoso' -Role 'Mail.Send' -WhatIf

        $r.ScopeGroupName | Should -Be 'RBAC-AppScope-Contoso'
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-RBAC4AppUnifiedGroup -Times 1 -ParameterFilter {
            $Name -eq 'RBAC-AppScope-Contoso'
        }
    }

    It 'throws when AccessGroupName and GroupPrefix are both explicitly set' {
        {
            New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupName 'RBAC-AppScope-Contoso' -GroupPrefix 'Um365Prod' -WhatIf
        } | Should -Throw '*cannot be used together*'
    }

    It 'does not perform any mutating EXO calls under -WhatIf' {
        $null = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1' -Role 'Mail.Send' -WhatIf
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 0
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-UnifiedGroup -Times 0
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Add-UnifiedGroupLinks -Times 0
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ServicePrincipal -Times 0
    }

    It 'reports the pre-existing and newly-added members in MembersFinal' {
        Mock -ModuleName EXORBACforAppManagement Get-UnifiedGroupLinks { @([pscustomobject]@{ PrimarySmtpAddress = 'existing@contoso.com'; Name = 'existing' }) }

        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1' -Members 'shared@contoso.com' -Role 'Mail.Send' -Confirm:$false

        $r.MembersFinal | Should -Contain 'existing@contoso.com'
        $r.MembersFinal | Should -Contain 'shared@contoso.com'
    }

    It 'skips creating a role assignment that already exists and is scoped to the target management scope' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment {
            [pscustomobject]@{ Name = 'AppMailSend-Contoso'; Role = 'Application Mail.Send'; RoleAssigneeName = '22222222-2222-2222-2222-222222222222'; RecipientWriteScope = 'CustomRecipientScope'; CustomRecipientWriteScope = $null; CustomResourceScope = 'MSRAo1P-Contoso' }
        }

        $r = New-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1' -Role 'Mail.Send' -Confirm:$false

        $r.RoleAssignments | Should -HaveCount 1
        ($r.Warnings -join ';') | Should -Match "already exists and is scoped to management scope 'MSRAo1P-Contoso'"
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 0
    }

    It 'warns and suggests Set-RBAC4AppEntry when an assignment is still scoped directly to the group (legacy)' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment {
            [pscustomobject]@{ Name = 'AppMailSend-Contoso'; Role = 'Application Mail.Send'; RoleAssigneeName = '22222222-2222-2222-2222-222222222222'; RecipientWriteScope = 'Group'; CustomRecipientWriteScope = $null; CustomResourceScope = 'Um365RAo1-Contoso_20d5848c-4d61-4b82-a44f-205adc37321f' }
        }

        $r = New-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1' -Role 'Mail.Send' -Confirm:$false

        $r.Errors | Should -BeNullOrEmpty
        ($r.Warnings -join ';') | Should -Match 'scoped directly to group.*Set-RBAC4AppEntry -AssignmentScope ManagementScope'
        ($r.Warnings -join ';') | Should -Match 'Set-RBAC4AppEntry'
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 0
    }

    It 'warns instead of erroring when a same-named assignment exists but is scoped elsewhere' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment {
            [pscustomobject]@{ Name = 'AppMailSend-Contoso'; Role = 'Application Mail.Send'; RoleAssigneeName = '22222222-2222-2222-2222-222222222222'; RecipientWriteScope = 'Group'; CustomRecipientWriteScope = $null; CustomResourceScope = 'SomeOtherGroup_20d5848c-4d61-4b82-a44f-205adc37321f' }
        }

        $r = New-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1' -Role 'Mail.Send' -Confirm:$false

        $r.Errors | Should -BeNullOrEmpty
        ($r.Warnings -join ';') | Should -Match "scoped to 'SomeOtherGroup', not management scope 'MSRAo1P-Contoso'"
        ($r.Warnings -join ';') | Should -Match 'Set-RBAC4AppEntry -AssignmentScope ManagementScope'
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 0
    }

    It 'records an error when a same-named assignment exists for a different role' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment {
            [pscustomobject]@{
                Name                      = 'AppMailSend-Contoso'
                Role                      = 'Application Calendars.Read'
                RoleAssigneeName          = '22222222-2222-2222-2222-222222222222'
                RecipientWriteScope       = 'Group'
                CustomRecipientWriteScope = $null
                CustomResourceScope       = 'Um365RAo1-Contoso_20d5848c-4d61-4b82-a44f-205adc37321f'
            }
        }

        Mock -ModuleName EXORBACforAppManagement New-RBAC4AppDistributionGroup { [pscustomobject]@{ OwnerRequested = @('o'); OwnerAdded = @('o'); Group = [pscustomobject]@{ DistinguishedName = 'CN=g,OU=contoso,DC=prod' } } }
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroupMember { @() }
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -Role 'Mail.Send' -Confirm:$false

        ($r.Errors -join ';') | Should -Match "bound to role 'Application Calendars.Read', not 'Application Mail.Send'"
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 0
    }
}

Describe 'New-RBAC4AppEntry -AccessGroupType' {
    BeforeEach {
        Mock -ModuleName EXORBACforAppManagement Get-ConnectionInformation { [pscustomobject]@{ TenantId = 'tenant-1'; UserPrincipalName = 'admin@contoso.com' } }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementScope { }
        Mock -ModuleName EXORBACforAppManagement New-ManagementScope { [pscustomobject]@{ Name = $Name; RecipientFilter = $RecipientRestrictionFilter } }
        Mock -ModuleName EXORBACforAppManagement Set-ManagementScope { }
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { @($script:ExoSp) }
        Mock -ModuleName EXORBACforAppManagement New-RBAC4AppUnifiedGroup { [pscustomobject]@{ OwnerRequested = @('o'); OwnerAdded = @('o') } }
        Mock -ModuleName EXORBACforAppManagement New-RBAC4AppDistributionGroup { [pscustomobject]@{ OwnerRequested = @('o'); OwnerAdded = @('o'); Group = [pscustomobject]@{ Name = 'g'; DistinguishedName = 'CN=g,OU=contoso,DC=prod' } } }
        Mock -ModuleName EXORBACforAppManagement Get-Recipient { [pscustomobject]@{ RecipientTypeDetails = 'MailUniversalSecurityGroup'; PrimarySmtpAddress = 'shared@contoso.com'; DisplayName = 'mesg'; ManagedBy = @(); DistinguishedName = 'CN=OnPrem-Scope,OU=contoso,DC=prod' } }
        Mock -ModuleName EXORBACforAppManagement Register-EXOServicePrincipal { }
        Mock -ModuleName EXORBACforAppManagement Get-UnifiedGroupLinks { @() }
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroupMember { @() }
        Mock -ModuleName EXORBACforAppManagement Add-UnifiedGroupLinks { }
        Mock -ModuleName EXORBACforAppManagement Add-DistributionGroupMember { }
        Mock -ModuleName EXORBACforAppManagement New-ManagementRoleAssignment { }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { }
        Mock -ModuleName EXORBACforAppManagement Export-Clixml { }
    }

    It 'DistributionList: provisions a distribution list and adds members via Add-DistributionGroupMember' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType DistributionList -Members 'shared@contoso.com' -Role 'Mail.Send' -Confirm:$false
        $r.AccessGroupType | Should -Be 'DistributionList'
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-RBAC4AppDistributionGroup -Times 1
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Add-DistributionGroupMember -Times 1
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Add-UnifiedGroupLinks -Times 0
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-RBAC4AppUnifiedGroup -Times 0
    }

    It 'HybridMailEnabledSecurityGroup: references an existing group, never creates, and skips members' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType MailEnabledSecurityGroup -AccessGroupName 'OnPrem-Scope' -Members 'shared@contoso.com' -Role 'Mail.Send' -Confirm:$false
        $r.AccessGroupType  | Should -Be 'HybridMailEnabledSecurityGroup'
        $r.ScopeGroupName | Should -Be 'OnPrem-Scope'
        ($r.Warnings -join ';') | Should -Match 'managed on-premises'
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-RBAC4AppUnifiedGroup -Times 0
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-RBAC4AppDistributionGroup -Times 0
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Add-UnifiedGroupLinks -Times 0
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Add-DistributionGroupMember -Times 0
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 1
    }

    It 'HybridMailEnabledSecurityGroup: records an error when -AccessGroupName is omitted' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType HybridMailEnabledSecurityGroup -Role 'Mail.Send' -Confirm:$false
        ($r.Errors -join ';') | Should -Match 'AccessGroupName is required'
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 0
    }

    It 'HybridMailEnabledSecurityGroup: records an error when the referenced group does not exist' {
        Mock -ModuleName EXORBACforAppManagement Get-Recipient { }
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType HybridMailEnabledSecurityGroup -AccessGroupName 'Missing-Scope' -Role 'Mail.Send' -Confirm:$false
        ($r.Errors -join ';') | Should -Match 'was not found'
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 0
    }

    It 'HybridMailEnabledSecurityGroup: records an error (no role assignment) when the recipient is not a security group' {
        Mock -ModuleName EXORBACforAppManagement Get-Recipient { [pscustomobject]@{ RecipientTypeDetails = 'UserMailbox'; DisplayName = 'someone'; ManagedBy = @() } }
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType HybridMailEnabledSecurityGroup -AccessGroupName 'someone' -Role 'Mail.Send' -Confirm:$false
        ($r.Errors -join ';') | Should -Match "is of type 'UserMailbox'.*requires a mail-enabled security group"
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 0
    }

    It 'HybridMailEnabledSecurityGroup: accepts a MailNonUniversalGroup recipient' {
        Mock -ModuleName EXORBACforAppManagement Get-Recipient { [pscustomobject]@{ RecipientTypeDetails = 'MailNonUniversalGroup'; DisplayName = 'legacy'; ManagedBy = @(); DistinguishedName = 'CN=Legacy,DC=prod' } }
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType HybridMailEnabledSecurityGroup -AccessGroupName 'Legacy' -Role 'Mail.Send' -Confirm:$false
        $r.Errors | Should -BeNullOrEmpty
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 1
    }

    It 'HybridMailEnabledSecurityGroup: warns that -ManagedBy and -BootstrapMember are ignored when set to non-default values' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType HybridMailEnabledSecurityGroup -AccessGroupName 'OnPrem-Scope' -ManagedBy 'custom-owner@contoso.com' -BootstrapMember 'custom-bootstrap@contoso.com' -Role 'Mail.Send' -Confirm:$false
        ($r.Warnings -join ';') | Should -Match 'ManagedBy was ignored'
        ($r.Warnings -join ';') | Should -Match 'BootstrapMember was ignored'
    }

    It 'HybridMailEnabledSecurityGroup: does not warn about -ManagedBy/-BootstrapMember when left at their defaults' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType HybridMailEnabledSecurityGroup -AccessGroupName 'OnPrem-Scope' -Role 'Mail.Send' -Confirm:$false
        ($r.Warnings -join ';') | Should -Not -Match 'ManagedBy was ignored'
        ($r.Warnings -join ';') | Should -Not -Match 'BootstrapMember was ignored'
    }
}

Describe 'New-RBAC4AppEntry management scope' {
    BeforeEach {
        Mock -ModuleName EXORBACforAppManagement Get-ConnectionInformation { [pscustomobject]@{ TenantId = 'tenant-1'; UserPrincipalName = 'admin@contoso.com' } }
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { @($script:ExoSp) }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementScope { }
        Mock -ModuleName EXORBACforAppManagement New-ManagementScope { [pscustomobject]@{ Name = $Name; RecipientFilter = $RecipientRestrictionFilter } }
        Mock -ModuleName EXORBACforAppManagement Set-ManagementScope { }
        Mock -ModuleName EXORBACforAppManagement New-RBAC4AppDistributionGroup { [pscustomobject]@{ OwnerRequested = @('o'); OwnerAdded = @('o'); Group = [pscustomobject]@{ Name = 'UDLRAo1P-Contoso'; DistinguishedName = "CN=UDLRAo1P-Contoso,OU=contoso,DC=prod" } } }
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroupMember { @() }
        Mock -ModuleName EXORBACforAppManagement Add-DistributionGroupMember { }
        Mock -ModuleName EXORBACforAppManagement Get-Recipient { [pscustomobject]@{ PrimarySmtpAddress = "$Identity" } }
        Mock -ModuleName EXORBACforAppManagement Register-EXOServicePrincipal { }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { }
        Mock -ModuleName EXORBACforAppManagement New-ManagementRoleAssignment { [pscustomobject]@{ Name = $Name } }
        Mock -ModuleName EXORBACforAppManagement Export-Clixml { }
    }

    It 'emits one result with a warning when the summary export fails after provisioning' {
        Mock -ModuleName EXORBACforAppManagement Export-Clixml { throw 'file in use' }

        $r = @(New-RBAC4AppEntry -RegisteredAppName 'Contoso' -Role 'Mail.Send' -SummaryPath $TestDrive -Confirm:$false)

        $r.Count | Should -Be 1
        $r[0].Errors | Should -BeNullOrEmpty
        ($r[0].Warnings -join ';') | Should -Match 'file in use'
    }

    It 'Group (default): assigns directly to the scope group with -RecipientGroupScope and creates no management scope' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -Role 'Mail.Send' -Confirm:$false

        $r.Errors | Should -BeNullOrEmpty
        $r.AssignmentScope | Should -Be 'RecipientGroupScope'
        $r.ManagementScopeName | Should -BeNullOrEmpty
        $r.ManagementScopeCreated | Should -BeFalse
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementScope -Times 0
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 1 -ParameterFilter {
            $RecipientGroupScope -eq 'USRACo1P-Contoso' -and -not $CustomResourceScope
        }
    }

    It 'Group (default): skips an assignment already bound directly to the group' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { [pscustomobject]@{ Name = 'AppMailSend-Contoso'; Role = 'Application Mail.Send'; RoleAssigneeName = 'Contoso_SP'; RecipientWriteScope = 'Group'; CustomRecipientWriteScope = $null; CustomResourceScope = 'USRACo1P-Contoso_20d5848c-4d61-4b82-a44f-205adc37321f' } }

        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -Role 'Mail.Send' -Confirm:$false

        ($r.Warnings -join ';') | Should -Match "scoped directly to group 'USRACo1P-Contoso'; skipping creation"
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 0
    }

    It 'rejects -AssignmentScope RecipientGroupScope for a non-Group scope kind' {
        { New-RBAC4AppEntry -RegisteredAppName 'Contoso' -ScopeKind Recipients -ScopeRecipients 'a@contoso.com' -AssignmentScope RecipientGroupScope -Confirm:$false } |
            Should -Throw '*can only be used with -ScopeKind Group*'
    }

    It 'warns that -ManagementScopeName is ignored with RecipientGroupScope' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -ManagementScopeName 'Contoso-Scope' -Role 'Mail.Send' -Confirm:$false -WarningAction SilentlyContinue
        ($r.Warnings -join ';') | Should -Match '-ManagementScopeName only applies to -AssignmentScope ManagementScope'
    }

    It 'Group with ManagementScope: creates a MemberOfGroup management scope and assigns with -CustomResourceScope' {
        $r = New-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -Role 'Mail.Send' -Confirm:$false

        $r.Errors | Should -BeNullOrEmpty
        $r.ScopeKind | Should -Be 'Group'
        $r.ManagementScopeName | Should -Be 'MSRAo1P-Contoso'
        $r.ManagementScopeFilter | Should -Be "MemberOfGroup -eq 'CN=UDLRAo1P-Contoso,OU=contoso,DC=prod'"
        $r.ManagementScopeCreated | Should -BeTrue
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementScope -Times 1 -ParameterFilter {
            $Name -eq 'MSRAo1P-Contoso' -and $RecipientRestrictionFilter -eq "MemberOfGroup -eq 'CN=UDLRAo1P-Contoso,OU=contoso,DC=prod'"
        }
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 1 -ParameterFilter {
            $CustomResourceScope -eq 'MSRAo1P-Contoso' -and -not $RecipientGroupScope
        }
    }

    It 'Recipients: builds a PrimarySmtpAddress filter and never touches a group' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -ScopeKind Recipients -ScopeRecipients 'b@contoso.com', 'a@contoso.com' -Role 'Mail.Send' -Confirm:$false

        $r.Errors | Should -BeNullOrEmpty
        $r.ScopeGroupName | Should -BeNullOrEmpty
        $r.AccessGroupType | Should -BeNullOrEmpty
        $r.ManagementScopeFilter | Should -Be "(PrimarySmtpAddress -eq 'a@contoso.com') -or (PrimarySmtpAddress -eq 'b@contoso.com')"
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-RBAC4AppDistributionGroup -Times 0
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Add-DistributionGroupMember -Times 0
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 1 -ParameterFilter { $CustomResourceScope -eq 'MSRAo1P-Contoso' }
    }

    It 'Recipients: warns that explicitly supplied group parameters are ignored' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -ScopeKind Recipients -ScopeRecipients 'a@contoso.com' -Members 'x@contoso.com' -Role 'Mail.Send' -Confirm:$false
        ($r.Warnings -join ';') | Should -Match '-Members only applies to -ScopeKind Group'
    }

    It 'Recipients: records an error when -ScopeRecipients is missing' {
        { New-RBAC4AppEntry -RegisteredAppName 'Contoso' -ScopeKind Recipients -Role 'Mail.Send' -Confirm:$false } | Should -Throw '*ScopeRecipients is required*'
    }

    It 'Tag: builds a CustomAttribute filter defaulting the value to the scope name' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -ScopeKind Tag -ScopeTagAttribute CustomAttribute7 -Role 'Mail.Send' -Confirm:$false
        $r.ManagementScopeFilter | Should -Be "CustomAttribute7 -eq 'MSRAo1P-Contoso'"
    }

    It 'Filter: passes a raw filter through and honours -ManagementScopeName' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -ScopeKind Filter -ScopeFilter "Department -eq 'Sales'" -ManagementScopeName 'Sales-Scope' -Role 'Mail.Send' -Confirm:$false
        $r.ManagementScopeName | Should -Be 'Sales-Scope'
        $r.ManagementScopeFilter | Should -Be "Department -eq 'Sales'"
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 1 -ParameterFilter { $CustomResourceScope -eq 'Sales-Scope' }
    }

    It 'leaves an existing scope with a different filter unchanged and warns' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementScope { [pscustomobject]@{ Name = 'MSRAo1P-Contoso'; RecipientFilter = "CustomAttribute1 -eq 'old'" } }
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -ScopeKind Tag -ScopeTagValue 'new' -Role 'Mail.Send' -Confirm:$false
        ($r.Warnings -join ';') | Should -Match 'different filter'
        $r.ManagementScopeCreated | Should -BeFalse
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Set-ManagementScope -Times 0
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementScope -Times 0
    }

    It 'does not create the management scope under -WhatIf' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -ScopeKind Tag -Role 'Mail.Send' -WhatIf
        $r.ManagementScopeName | Should -Be 'MSRAo1P-Contoso'
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementScope -Times 0
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 0
    }

    It 'throws when -ManagementScopeName and -ManagementScopePrefix are both set' {
        { New-RBAC4AppEntry -RegisteredAppName 'Contoso' -ManagementScopeName 'a' -ManagementScopePrefix 'b' -WhatIf } | Should -Throw '*cannot be used together*'
    }
}

Describe 'New-RBAC4AppEntry validation and failure paths' {
    It 'records an error and creates nothing when the service principal directory read fails' {
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { throw 'EXO unavailable' }
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -AppId '11111111-1111-1111-1111-111111111111' -SpObjectId '22222222-2222-2222-2222-222222222222' -Role 'Mail.Send' -Confirm:$false

        ($r.Errors -join ';') | Should -Match 'EXO unavailable'
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Register-EXOServicePrincipal -Times 0
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 0
    }

    It 'records an error and assigns no role when the EXO service principal cannot be created' {
        Mock -ModuleName EXORBACforAppManagement Register-EXOServicePrincipal { throw "Failed to create Exchange Online service principal 'Contoso_SP'" }
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -Role 'Mail.Send' -Confirm:$false

        ($r.Errors -join ';') | Should -Match 'Failed to create Exchange Online service principal'
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 0
    }

    It 'derives AppId-based names when the application display name has no Exchange-safe characters' {
        $nonAscii = -join ([char[]](0x65E5, 0x672C))
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal {
            @([pscustomobject]@{ DisplayName = "$(-join ([char[]](0x65E5, 0x672C)))_SP"; AppId = '11111111-1111-1111-1111-111111111111'; ObjectId = '22222222-2222-2222-2222-222222222222' })
        }
        $r = New-RBAC4AppEntry -RegisteredAppName $nonAscii -Role 'Mail.Send' -Confirm:$false

        $r.Errors | Should -BeNullOrEmpty
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-RBAC4AppDistributionGroup -Times 1 -ParameterFilter {
            $Name -eq 'USRACo1P-11111111111111111111111111111111' -and $GroupType -eq 'Security'
        }
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 1 -ParameterFilter {
            $Name -eq 'AppMailSend-11111111111111111111111111111111'
        }
    }

    It '-FailOnError writes one RBAC4AppOperationFailed error after emitting the summary' {
        Mock -ModuleName EXORBACforAppManagement New-ManagementRoleAssignment { throw 'assignment denied' }
        $errs = $null
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -Role 'Mail.Send' -Confirm:$false -FailOnError -ErrorVariable errs -ErrorAction SilentlyContinue

        @($r).Count | Should -Be 1
        ($r.Errors -join ';') | Should -Match 'assignment denied'
        $failed = @($errs | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] -and $_.FullyQualifiedErrorId -like 'RBAC4AppOperationFailed*' })
        $failed.Count | Should -Be 1
        $failed[0].Exception.Message | Should -Match "New-RBAC4AppEntry reported 1 error\(s\) for 'Contoso'"
    }

    BeforeEach {
        Mock -ModuleName EXORBACforAppManagement Get-ConnectionInformation { [pscustomobject]@{ TenantId = 'tenant-1'; UserPrincipalName = 'admin@contoso.com' } }
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { @($script:ExoSp) }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementScope { }
        Mock -ModuleName EXORBACforAppManagement New-ManagementScope { [pscustomobject]@{ Name = $Name; RecipientFilter = $RecipientRestrictionFilter } }
        Mock -ModuleName EXORBACforAppManagement Set-ManagementScope { }
        Mock -ModuleName EXORBACforAppManagement New-RBAC4AppDistributionGroup { [pscustomobject]@{ OwnerRequested = @('o'); OwnerAdded = @('o'); Group = [pscustomobject]@{ Name = 'UDLRAo1P-Contoso'; DistinguishedName = "CN=UDLRAo1P-Contoso,OU=contoso,DC=prod" } } }
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroupMember { @() }
        Mock -ModuleName EXORBACforAppManagement Add-DistributionGroupMember { }
        Mock -ModuleName EXORBACforAppManagement Get-Recipient { [pscustomobject]@{ PrimarySmtpAddress = "$Identity" } }
        Mock -ModuleName EXORBACforAppManagement Register-EXOServicePrincipal { }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { }
        Mock -ModuleName EXORBACforAppManagement New-ManagementRoleAssignment { [pscustomobject]@{ Name = $Name } }
        Mock -ModuleName EXORBACforAppManagement Export-Clixml { }
    }

    It 'throws for <Name>' -TestCases @(
        @{ Name = 'scope name together with prefix';     Splat = @{ ManagementScopeName = 'x'; ManagementScopePrefix = 'y' }; Message = '*cannot be used together*' }
        @{ Name = 'Recipients without -ScopeRecipients'; Splat = @{ ScopeKind = 'Recipients' };                            Message = '*-ScopeRecipients is required*' }
        @{ Name = 'Filter without -ScopeFilter';         Splat = @{ ScopeKind = 'Filter' };                                Message = '*-ScopeFilter is required*' }
        @{ Name = 'group name together with prefix';     Splat = @{ AccessGroupName = 'x'; GroupPrefix = 'y' };            Message = '*cannot be used together*' }
    ) {
        param($Splat, $Message)
        { New-RBAC4AppEntry -RegisteredAppName 'Contoso' @Splat -Confirm:$false } | Should -Throw $Message
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 0
    }

    It 'still provisions when Get-ConnectionInformation fails, warning that member filtering is skipped' {
        Mock -ModuleName EXORBACforAppManagement Get-ConnectionInformation { throw 'not connected' }
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -Members 'shared@contoso.com' -Role 'Mail.Send' -Confirm:$false -WarningAction SilentlyContinue

        $r.TenantId | Should -BeNullOrEmpty
        ($r.Warnings -join ';') | Should -Match 'connection user filtering will be skipped'
        $r.MembersAdded | Should -Contain 'shared@contoso.com'
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-ManagementRoleAssignment -Times 1
    }

    It 'records an error instead of throwing when the role assignment cannot be created' {
        Mock -ModuleName EXORBACforAppManagement New-ManagementRoleAssignment { throw 'quota exceeded' }
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -Role 'Mail.Send' -Confirm:$false
        ($r.Errors -join ';') | Should -Match 'quota exceeded'
    }
}

Describe 'New-RBAC4AppEntry scope group send restriction (CloudMailEnabledSecurityGroup default)' {
    BeforeAll {
        function global:New-DistributionGroup { param($Name, $DisplayName, $Alias, $Type, $ManagedBy, $Members) }
        function global:Set-DistributionGroup { param($Identity, $HiddenFromAddressListsEnabled, $RequireSenderAuthenticationEnabled, $MemberJoinRestriction, $MemberDepartRestriction, [string[]]$AcceptMessagesOnlyFromSendersOrMembers, [switch]$BypassSecurityGroupManagerCheck) }
        function global:Add-DistributionGroupMember { param($Identity, $Member, [switch]$BypassSecurityGroupManagerCheck) }
        function global:Get-DistributionGroup { param($Identity) }
        function global:Get-UnifiedGroup { param($Identity) }
    }

    AfterAll {
        foreach ($n in 'New-DistributionGroup', 'Set-DistributionGroup') {
            Remove-Item "Function:\global:$n" -ErrorAction SilentlyContinue
        }
    }

    BeforeEach {
        $script:groupCreated = $false
        Mock -ModuleName EXORBACforAppManagement Get-ConnectionInformation { [pscustomobject]@{ TenantId = 'tenant-1'; UserPrincipalName = 'admin@contoso.com' } }
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { @($script:ExoSp) }
        Mock -ModuleName EXORBACforAppManagement Register-EXOServicePrincipal { }
        Mock -ModuleName EXORBACforAppManagement Get-UnifiedGroup { }
        Mock -ModuleName EXORBACforAppManagement New-DistributionGroup { $script:groupCreated = $true; [pscustomobject]@{ Name = $Name; DisplayName = $DisplayName } }
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroup {
            if ($script:groupCreated) { [pscustomobject]@{ Name = $Identity; DisplayName = $Identity; RecipientTypeDetails = 'MailUniversalSecurityGroup'; DistinguishedName = "CN=$Identity,DC=prod" } }
        }
        Mock -ModuleName EXORBACforAppManagement Set-DistributionGroup { }
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroupMember { @() }
        Mock -ModuleName EXORBACforAppManagement Add-DistributionGroupMember { }
        # The default owner GraphAPI-Dummy-owner does not exist; members resolve.
        Mock -ModuleName EXORBACforAppManagement Get-Recipient {
            if ($Identity -eq 'GraphAPI-Dummy-owner') { return }
            [pscustomobject]@{ PrimarySmtpAddress = $Identity; Name = $Identity; DistinguishedName = "CN=$Identity,DC=prod" }
        }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { }
        Mock -ModuleName EXORBACforAppManagement New-ManagementRoleAssignment { }
        Mock -ModuleName EXORBACforAppManagement Export-Clixml { }
    }

    It 'creates the group, skips the owner restriction with a summary warning, and bypasses the manager check' {
        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -Members 'shared@contoso.com' -Role 'Mail.Send' -Confirm:$false -WarningAction SilentlyContinue

        $r.Errors | Should -BeNullOrEmpty
        $r.AccessGroupType | Should -Be 'CloudMailEnabledSecurityGroup'
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-DistributionGroup -Times 1 -Exactly -ParameterFilter { $Name -eq 'USRACo1P-Contoso' -and $Type -eq 'Security' }
        ($r.Warnings -join ';') | Should -Match "Scope group 'USRACo1P-Contoso': send restriction skipped"
        # Sender authentication is still required; no allowed-senders list is set.
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Set-DistributionGroup -Times 1 -ParameterFilter {
            $RequireSenderAuthenticationEnabled -eq $true -and -not $PSBoundParameters.ContainsKey('HiddenFromAddressListsEnabled') -and -not $AcceptMessagesOnlyFromSendersOrMembers
        }
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Set-DistributionGroup -Times 0 -ParameterFilter { $AcceptMessagesOnlyFromSendersOrMembers }
        # Every group change bypasses the manager check (the operator is not the group's owner).
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Set-DistributionGroup -Times 0 -ParameterFilter { -not $BypassSecurityGroupManagerCheck }
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Add-DistributionGroupMember -Times 1 -Exactly -ParameterFilter { $Member -eq 'shared@contoso.com' -and $BypassSecurityGroupManagerCheck }
    }

    It 'warns in the summary when the existing scope group has no send restriction' {
        $script:groupCreated = $true
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroup { [pscustomobject]@{ Name = $Identity; DisplayName = $Identity; RecipientTypeDetails = 'MailUniversalSecurityGroup'; AcceptMessagesOnlyFromSendersOrMembers = @(); ManagedBy = @('GraphAPI-Dummy-owner'); DistinguishedName = "CN=$Identity,DC=prod" } }

        $r = New-RBAC4AppEntry -RegisteredAppName 'Contoso' -Role 'Mail.Send' -Confirm:$false -WarningAction SilentlyContinue

        ($r.Warnings -join ';') | Should -Match "Scope group 'USRACo1P-Contoso' has no send restriction"
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName New-DistributionGroup -Times 0
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Set-DistributionGroup -Times 0
    }
}

Describe 'New-RBAC4AppEntry name collisions and existing members' {
    BeforeEach {
        # App A ("Mail App") is provisioned; app B ("Mail.App") derives the same names.
        $script:appA = [pscustomobject]@{ DisplayName = 'Mail App_SP'; AppId = 'aaaaaaaa-1111-1111-1111-111111111111'; ObjectId = 'aaaaaaaa-2222-2222-2222-222222222222' }
        $script:appB = [pscustomobject]@{ DisplayName = 'Mail.App_SP'; AppId = 'bbbbbbbb-1111-1111-1111-111111111111'; ObjectId = 'bbbbbbbb-2222-2222-2222-222222222222' }
        $script:assignmentA = [pscustomobject]@{ Name = 'AppMailSend-MailApp'; Role = 'Application Mail.Send'; RoleAssigneeType = 'ServicePrincipal'; RoleAssigneeName = $script:appA.ObjectId; RecipientWriteScope = 'Group'; CustomRecipientWriteScope = $null; CustomResourceScope = 'USRACo1P-MailApp_20d5848c-4d61-4b82-a44f-205adc37321f' }
        $script:memberLinks = @()

        Mock -ModuleName EXORBACforAppManagement Get-ConnectionInformation { [pscustomobject]@{ TenantId = 'tenant-1'; UserPrincipalName = 'admin@contoso.com' } }
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { @($script:appA, $script:appB) }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { if (-not (Test-Path variable:Identity) -or $Identity -eq $script:assignmentA.Name) { $script:assignmentA } }
        Mock -ModuleName EXORBACforAppManagement New-RBAC4AppScopeGroup { [pscustomobject]@{ OwnerRequested = @('o'); OwnerAdded = @('o'); AlreadyExisted = $true; Group = [pscustomobject]@{ DistinguishedName = 'CN=g' } } }
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroupMember { $script:memberLinks }
        Mock -ModuleName EXORBACforAppManagement Get-UnifiedGroupLinks { $script:memberLinks }
        Mock -ModuleName EXORBACforAppManagement Get-Recipient { [pscustomobject]@{ Name = ([string]$Identity -replace '@.*', ''); PrimarySmtpAddress = $Identity } }
        Mock -ModuleName EXORBACforAppManagement Register-EXOServicePrincipal { }
        Mock -ModuleName EXORBACforAppManagement Add-DistributionGroupMember { }
        Mock -ModuleName EXORBACforAppManagement Add-UnifiedGroupLinks { }
        Mock -ModuleName EXORBACforAppManagement New-ManagementRoleAssignment { [pscustomobject]@{ Name = $Name } }
        Mock -ModuleName EXORBACforAppManagement Export-Clixml { }
    }

    It 'stops before any change when the generated names belong to another application (<Role>)' -ForEach @(
        @{ Role = 'Mail.Send' }       # same role assignment name
        @{ Role = 'Calendars.Read' }  # different assignment name, same scope group
    ) {
        $r = New-RBAC4AppEntry -AppId $script:appB.AppId -Role $Role -Members 'ceo@contoso.com' -Confirm:$false
        $r.Errors -join ';' | Should -Match 'Name collision'
        $r.RoleAssignments | Should -BeNullOrEmpty
        $r.MembersAdded | Should -BeNullOrEmpty
        Should -Invoke -ModuleName EXORBACforAppManagement New-RBAC4AppScopeGroup -Times 0 -Exactly
        Should -Invoke -ModuleName EXORBACforAppManagement Add-DistributionGroupMember -Times 0 -Exactly
        Should -Invoke -ModuleName EXORBACforAppManagement New-ManagementRoleAssignment -Times 0 -Exactly
    }

    It 'stops when the generated management scope belongs to another application' {
        $script:assignmentA.Name = 'Other'
        $script:assignmentA.RecipientWriteScope = 'CustomRecipientScope'
        $script:assignmentA.CustomResourceScope = 'MSRAo1P-MailApp'
        $r = New-RBAC4AppEntry -AppId $script:appB.AppId -ScopeKind Tag -Confirm:$false
        $r.Errors -join ';' | Should -Match "Name collision.*management scope 'MSRAo1P-MailApp'"
    }

    It 'still lets the owning application re-run' {
        $r = New-RBAC4AppEntry -AppId $script:appA.AppId -Members 'u1@contoso.com' -Confirm:$false
        $r.Errors | Should -BeNullOrEmpty
        $r.MembersAdded | Should -Be @('u1@contoso.com')
        $r.RoleAssignments | Should -HaveCount 1
    }

    It 'reports no member as added under -WhatIf' {
        $r = New-RBAC4AppEntry -AppId $script:appA.AppId -Members 'new@contoso.com' -WhatIf
        $r.Errors | Should -BeNullOrEmpty
        $r.MembersRequested | Should -Contain 'new@contoso.com'
        $r.MembersAdded | Should -BeNullOrEmpty
        $r.MembersFinal | Should -Not -Contain 'new@contoso.com'
    }

    It 'saves the summary only with -SummaryPath' {
        Mock -ModuleName EXORBACforAppManagement Export-RBAC4AppSummary { }
        $null = New-RBAC4AppEntry -AppId $script:appA.AppId -Confirm:$false
        Should -Invoke -ModuleName EXORBACforAppManagement Export-RBAC4AppSummary -Times 0 -Exactly
        Should -Invoke -ModuleName EXORBACforAppManagement Export-Clixml -Times 0 -Exactly
        $null = New-RBAC4AppEntry -AppId $script:appA.AppId -SummaryPath $TestDrive -Confirm:$false
        Should -Invoke -ModuleName EXORBACforAppManagement Export-RBAC4AppSummary -Times 1 -Exactly
    }

    It 'rejects an unknown role before any change' {
        { New-RBAC4AppEntry -AppId $script:appA.AppId -Role 'Mail.Send', 'Mail.Sned', 'Mail.Read' -Confirm:$false } | Should -Throw "*Unknown application role(s): 'Mail.Sned'*"
        Should -Invoke -ModuleName EXORBACforAppManagement New-RBAC4AppScopeGroup -Times 0 -Exactly
    }

    It 'uses one group name throughout for -AccessGroupName "My Scope_Group" (exists as "<Existing>")' -ForEach @(
        @{ Existing = ''; Expected = 'MyScopeGroup' }
        @{ Existing = 'MyScopeGroup'; Expected = 'MyScopeGroup' }
        @{ Existing = 'My Scope_Group'; Expected = 'My Scope_Group' }
    ) {
        $script:existing = $Existing
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { }
        Mock -ModuleName EXORBACforAppManagement Get-RBAC4AppScopeGroup { if ($Name -eq $script:existing) { [pscustomobject]@{ Name = $Name } } }
        $r = New-RBAC4AppEntry -AppId $script:appA.AppId -AccessGroupName 'My Scope_Group' -Members 'u1@contoso.com' -Confirm:$false
        $r.Errors | Should -BeNullOrEmpty
        $r.ScopeGroupName | Should -Be $Expected
        Should -Invoke -ModuleName EXORBACforAppManagement New-RBAC4AppScopeGroup -Times 1 -Exactly -ParameterFilter { $Name -eq $Expected }
        Should -Invoke -ModuleName EXORBACforAppManagement Add-DistributionGroupMember -Times 1 -Exactly -ParameterFilter { $Identity -eq $Expected }
        Should -Invoke -ModuleName EXORBACforAppManagement New-ManagementRoleAssignment -Times 1 -Exactly -ParameterFilter { $RecipientGroupScope -eq $Expected }
    }

    It "does not fall back to another application's group when a name is sanitized" {
        Mock -ModuleName EXORBACforAppManagement Get-RBAC4AppScopeGroup { }
        $r = New-RBAC4AppEntry -AppId $script:appB.AppId -Role 'Calendars.Read' -AccessGroupName 'USRACo1P-Mail App' -Confirm:$false
        $r.Errors -join ';' | Should -Match 'Name collision'
    }

    It 'warns when the existing assignment is disabled' {
        $script:assignmentA | Add-Member -NotePropertyName Enabled -NotePropertyValue $false
        $r = New-RBAC4AppEntry -AppId $script:appA.AppId -Confirm:$false -WarningAction SilentlyContinue
        $r.Warnings -join ';' | Should -Match "'AppMailSend-MailApp' is disabled"
    }

    It 'allows an explicitly named group that another application uses' {
        $r = New-RBAC4AppEntry -AppId $script:appB.AppId -Role 'Calendars.Read' -AccessGroupName 'USRACo1P-MailApp' -Members 'u1@contoso.com' -Confirm:$false
        $r.Errors | Should -BeNullOrEmpty
        Should -Invoke -ModuleName EXORBACforAppManagement New-ManagementRoleAssignment -Times 1 -Exactly
    }

    It 'changes nothing when role assignments cannot be read' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { throw 'throttled' }
        $r = New-RBAC4AppEntry -AppId $script:appA.AppId -Confirm:$false
        $r.Errors -join ';' | Should -Match 'throttled'
        Should -Invoke -ModuleName EXORBACforAppManagement New-RBAC4AppScopeGroup -Times 0 -Exactly
    }

    It 'skips members already in the group and still adds the others' {
        $script:memberLinks = @([pscustomobject]@{ Name = 'u1'; PrimarySmtpAddress = 'u1@contoso.com' })
        $r = New-RBAC4AppEntry -AppId $script:appA.AppId -Members 'u1@contoso.com', 'u2@contoso.com' -Confirm:$false
        $r.Errors | Should -BeNullOrEmpty
        $r.MembersAlreadyPresent | Should -Be @('u1@contoso.com')
        $r.MembersAdded | Should -Be @('u2@contoso.com')
        Should -Invoke -ModuleName EXORBACforAppManagement Add-DistributionGroupMember -Times 1 -Exactly
    }

    It 'does not treat an "already a member" error as a failure (<Type>)' -ForEach @(
        @{ Type = 'CloudMailEnabledSecurityGroup' }
        @{ Type = 'M365Group' }
    ) {
        # The membership read can lag behind a group that was just created with its bootstrap member.
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { }
        Mock -ModuleName EXORBACforAppManagement Add-DistributionGroupMember { throw 'The recipient "GraphAPI-Dummy" is already a member of the group.' }
        Mock -ModuleName EXORBACforAppManagement Add-UnifiedGroupLinks { throw 'The recipient "GraphAPI-Dummy" is already a member of the group.' }
        $r = New-RBAC4AppEntry -AppId $script:appA.AppId -AccessGroupType $Type -Confirm:$false
        $r.Errors | Should -BeNullOrEmpty
        $r.MembersAlreadyPresent | Should -Be @('GraphAPI-Dummy')
        Should -Invoke -ModuleName EXORBACforAppManagement New-ManagementRoleAssignment -Times 1 -Exactly
    }

    It 'records a failed member and carries on with the rest' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { }
        Mock -ModuleName EXORBACforAppManagement Add-DistributionGroupMember { throw 'access denied' } -ParameterFilter { $Member -eq 'bad@contoso.com' }
        $r = New-RBAC4AppEntry -AppId $script:appA.AppId -Members 'bad@contoso.com', 'u2@contoso.com' -Confirm:$false
        $r.Errors -join ';' | Should -Match "Failed to add member 'bad@contoso.com'.*access denied"
        $r.MembersAdded | Should -Be @('u2@contoso.com')
        Should -Invoke -ModuleName EXORBACforAppManagement New-ManagementRoleAssignment -Times 1 -Exactly
    }
}
