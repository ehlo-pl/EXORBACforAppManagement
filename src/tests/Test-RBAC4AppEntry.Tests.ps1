#requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'EXORBACforAppManagement' 'EXORBACforAppManagement.psd1') -Force

    # Global stubs so the module scope can resolve them and Pester can mock them on CI
    # (where ExchangeOnlineManagement is not installed). Parameters the code passes must be
    # declared so the mock can bind and filter on them. No Microsoft Graph stubs are needed: SP
    # resolution goes through Get-ServicePrincipal (EXO) only.
    function global:Get-ConnectionInformation { [CmdletBinding()] param() }
    function global:Get-UnifiedGroup { [CmdletBinding()] param([string]$Identity) }
    function global:Get-ServicePrincipal { [CmdletBinding()] param([string]$Identity) }
    function global:Get-ManagementRoleAssignment { [CmdletBinding()] param([string]$Role, [string]$Identity) }
    function global:Get-Recipient { [CmdletBinding()] param([string]$Identity) }
    function global:Get-UnifiedGroupLinks { [CmdletBinding()] param([string]$Identity, [string]$LinkType, $ResultSize) }
    function global:Get-DistributionGroup { [CmdletBinding()] param([string]$Identity) }
    function global:Get-DistributionGroupMember { [CmdletBinding()] param([string]$Identity, $ResultSize) }
    function global:Get-ManagementScope { [CmdletBinding()] param([string]$Identity) }

    # The EXO service principal pointer that both SP resolution (Resolve-RBAC4AppServicePrincipal)
    # and Test-RBAC4AppEntry's own ExoServicePrincipalExists check read via Get-ServicePrincipal.
    $script:GroupDn = 'CN=grp,OU=contoso,DC=prod'
    $script:ScopeObj = [pscustomobject]@{ Name = 'MSRAo1P-Contoso'; RecipientFilter = "MemberOfGroup -eq 'CN=grp,OU=contoso,DC=prod'" }
    $script:ExoSp = [pscustomobject]@{ DisplayName = 'Contoso_SP'; AppId = '11111111-1111-1111-1111-111111111111'; ObjectId = '22222222-2222-2222-2222-222222222222' }
}

AfterAll {
    Remove-Module EXORBACforAppManagement -Force -ErrorAction SilentlyContinue
    foreach ($n in 'Get-ConnectionInformation','Get-UnifiedGroup','Get-ServicePrincipal','Get-ManagementRoleAssignment','Get-Recipient','Get-UnifiedGroupLinks','Get-DistributionGroup','Get-DistributionGroupMember','Get-ManagementScope') {
        Remove-Item "Function:\global:$n" -ErrorAction SilentlyContinue
    }
}

Describe 'Test-RBAC4AppEntry' {
    BeforeEach {
        Mock -ModuleName EXORBACforAppManagement Get-ConnectionInformation { [pscustomobject]@{ TenantId = 'tenant-1'; UserPrincipalName = 'admin@contoso.com' } }
        Mock -ModuleName EXORBACforAppManagement Get-UnifiedGroup { [pscustomobject]@{ DisplayName = 'Um365RAo1-Contoso'; Identity = 'Um365RAo1-Contoso'; DistinguishedName = $script:GroupDn } }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementScope { $script:ScopeObj }
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { @($script:ExoSp) }
        # Non-parameter-filtered so individual It blocks can fully override it (a parameter-filtered
        # mock would otherwise keep matching ahead of a plain override).
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment {
            if ($Identity -eq 'AppMailSend-Contoso') {
                [pscustomobject]@{
                    Name                      = $Identity
                    Role                      = 'Application Mail.Send'
                    RoleAssigneeName          = 'Contoso_SP'
                    RecipientWriteScope       = 'CustomRecipientScope'
                    CustomRecipientWriteScope = $null
                    CustomResourceScope       = 'MSRAo1P-Contoso'
                    Identity                  = $Identity
                }
            }
        }
    }

    It 'RecipientGroupScope (default): reports IsValid for an assignment bound directly to the group without a management scope' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementScope { }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { [pscustomobject]@{ Name = 'AppMailSend-Contoso'; Role = 'Application Mail.Send'; RoleAssigneeName = 'Contoso_SP'; RecipientWriteScope = 'Group'; CustomRecipientWriteScope = $null; CustomResourceScope = 'Um365RAo1-Contoso_20d5848c-4d61-4b82-a44f-205adc37321f' } }

        $r = Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1'

        $r.IsValid | Should -BeTrue
        $r.AssignmentScope | Should -Be 'RecipientGroupScope'
        $r.ManagementScopeName | Should -BeNullOrEmpty
        $r.RoleAssignmentsFound | Should -Be @('AppMailSend-Contoso')
        $r.Missing | Should -BeNullOrEmpty
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Get-ManagementScope -Times 0
    }

    It 'falls back to the EffectiveUserName GUID when the resolved SpObjectId is empty, and still matches the assignment' {
        $fallbackGuid = 'abcdef01-2345-6789-abcd-ef0123456789'
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal {
            [pscustomobject]@{ DisplayName = 'Contoso_SP'; AppId = '11111111-1111-1111-1111-111111111111'; ObjectId = '' }
        }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementScope { }
        # This module's assignments report the raw object id as RoleAssigneeName.
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment {
            [pscustomobject]@{ Name = 'AppMailSend-Contoso'; Role = 'Application Mail.Send'; RoleAssigneeName = 'abcdef01-2345-6789-abcd-ef0123456789'; EffectiveUserName = 'abcdef01-2345-6789-abcd-ef0123456789'; RecipientWriteScope = 'Group'; CustomRecipientWriteScope = $null; CustomResourceScope = 'Um365RAo1-Contoso_20d5848c-4d61-4b82-a44f-205adc37321f' }
        }

        $warn = @()
        $r = Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1' -WarningVariable warn -WarningAction SilentlyContinue

        $r.SpObjectId | Should -Be $fallbackGuid
        $r.IsValid | Should -BeTrue
        $r.RoleAssignmentsFound | Should -Be @('AppMailSend-Contoso')
        ($r.Warnings -join ';') | Should -Match 'from EffectiveUserName'
        ($warn -join ';') | Should -Match 'from EffectiveUserName'
    }

    It 'leaves SpObjectId empty with a warning when no EffectiveUserName holds a GUID' {
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal {
            [pscustomobject]@{ DisplayName = 'Contoso_SP'; AppId = '11111111-1111-1111-1111-111111111111'; ObjectId = '' }
        }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment {
            [pscustomobject]@{ Name = 'AppMailSend-Contoso'; Role = 'Application Mail.Send'; RoleAssigneeName = 'Contoso_SP'; EffectiveUserName = 'NT AUTHORITY\SYSTEM (Contoso_SP)'; RecipientWriteScope = 'Group'; CustomRecipientWriteScope = $null; CustomResourceScope = 'Um365RAo1-Contoso_20d5848c-4d61-4b82-a44f-205adc37321f' }
        }

        $r = Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1' -WarningAction SilentlyContinue

        $r.SpObjectId | Should -BeNullOrEmpty
        ($r.Warnings -join ';') | Should -Match 'holds an object id \(GUID\); the field is left empty'
    }

    It 'RecipientGroupScope (default): reports a management-scoped assignment as missing with a re-bind hint' {
        $r = Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1'

        $r.IsValid | Should -BeFalse
        $r.RoleAssignmentsManagementScoped | Should -Be @('AppMailSend-Contoso')
        $r.RoleAssignmentsMissing | Should -Be @('AppMailSend-Contoso')
        ($r.Missing -join ';') | Should -Match "run Set-RBAC4AppEntry to bind it directly to group 'Um365RAo1-Contoso'"
    }

    It 'reports IsValid when every component is present' {
        $r = Test-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1'

        $r.IsValid | Should -BeTrue
        $r.ServicePrincipalExists | Should -BeTrue
        $r.ScopeGroupExists | Should -BeTrue
        $r.ExoServicePrincipalExists | Should -BeTrue
        $r.ScopeGroupName | Should -Be 'Um365RAo1-Contoso'
        $r.ExoServicePrincipalName | Should -Be 'Contoso_SP'
        $r.RoleAssignmentsFound | Should -Be @('AppMailSend-Contoso')
        $r.RoleAssignmentsMissing | Should -BeNullOrEmpty
        $r.Missing | Should -BeNullOrEmpty
    }

    It 'normalizes a short role name to its full Application role' {
        $r = Test-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1' -Role 'Mail.Send'
        $r.RolesExpected | Should -Be @('Application Mail.Send')
        $r.IsValid | Should -BeTrue
    }

    It 'flags a missing Unified Group' {
        Mock -ModuleName EXORBACforAppManagement Get-UnifiedGroup { }

        $r = Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1'
        $r.ScopeGroupExists | Should -BeFalse
        $r.IsValid | Should -BeFalse
        $r.Missing | Should -Contain "M365Group 'Um365RAo1-Contoso'"
    }

    It 'flags a missing Exchange Online service principal' {
        # Resolution still succeeds (matched by SpObjectId), but this record predates the "_SP"
        # naming convention and has no AppId, so it does not satisfy the pointer-existence check
        # inside Test-RBAC4AppEntry (which matches by AppId or by the "<Name>_SP" convention).
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal {
            @([pscustomobject]@{ DisplayName = 'Contoso'; AppId = $null; ObjectId = '22222222-2222-2222-2222-222222222222' })
        }

        $r = Test-RBAC4AppEntry -SpObjectId '22222222-2222-2222-2222-222222222222'
        $r.ServicePrincipalExists | Should -BeTrue
        $r.ExoServicePrincipalExists | Should -BeFalse
        $r.IsValid | Should -BeFalse
        $r.Missing | Should -Contain "Exchange Online service principal 'Contoso_SP'"
    }

    It 'flags a missing role assignment' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { }

        $r = Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1'
        $r.RoleAssignmentsMissing | Should -Be @('AppMailSend-Contoso')
        $r.RoleAssignmentsFound | Should -BeNullOrEmpty
        $r.IsValid | Should -BeFalse
    }

    It 'does not count an assignment whose role does not match' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment {
            [pscustomobject]@{
                Name                      = $Identity
                Role                      = 'Application Calendars.Read'
                RoleAssigneeName          = 'Contoso_SP'
                RecipientWriteScope       = 'Group'
                CustomRecipientWriteScope = $null
                CustomResourceScope       = 'Um365RAo1-Contoso_20d5848c-4d61-4b82-a44f-205adc37321f'
                Identity                  = $Identity
            }
        }

        $r = Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1'
        $r.RoleAssignmentsMissing | Should -Be @('AppMailSend-Contoso')
        $r.IsValid | Should -BeFalse
    }

    It 'does not count an assignment whose assignee does not match the resolved service principal' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment {
            [pscustomobject]@{
                Name                      = $Identity
                Role                      = 'Application Mail.Send'
                RoleAssigneeName          = 'OtherApp_SP'
                RecipientWriteScope       = 'Group'
                CustomRecipientWriteScope = $null
                CustomResourceScope       = 'Um365RAo1-Contoso_20d5848c-4d61-4b82-a44f-205adc37321f'
                Identity                  = $Identity
            }
        }

        $r = Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1'
        $r.RoleAssignmentsMissing | Should -Be @('AppMailSend-Contoso')
        $r.IsValid | Should -BeFalse
    }

    It 'reports the management scope name and filter' {
        $r = Test-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1'
        $r.ScopeKind | Should -Be 'Group'
        $r.ManagementScopeName | Should -Be 'MSRAo1P-Contoso'
        $r.ManagementScopeExists | Should -BeTrue
        $r.ManagementScopeFilterMatches | Should -BeTrue
        $r.ManagementScopeExpectedFilter | Should -Be "MemberOfGroup -eq 'CN=grp,OU=contoso,DC=prod'"
    }

    It 'flags a missing management scope' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementScope { throw 'not found' }

        $r = Test-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1'
        $r.ManagementScopeExists | Should -BeFalse
        $r.IsValid | Should -BeFalse
        $r.Missing | Should -Contain "Management scope 'MSRAo1P-Contoso'"
    }

    It 'flags a management scope whose filter has drifted' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementScope { [pscustomobject]@{ Name = 'MSRAo1P-Contoso'; RecipientFilter = "MemberOfGroup -eq 'CN=other,DC=prod'" } }

        $r = Test-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1'
        $r.ManagementScopeExists | Should -BeTrue
        $r.ManagementScopeFilterMatches | Should -BeFalse
        $r.IsValid | Should -BeFalse
    }

    It 'reports a legacy group-scoped assignment as missing with a migration hint' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment {
            [pscustomobject]@{
                Name                      = $Identity
                Role                      = 'Application Mail.Send'
                RoleAssigneeName          = 'Contoso_SP'
                RecipientWriteScope       = 'Group'
                CustomRecipientWriteScope = $null
                CustomResourceScope       = 'Um365RAo1-Contoso_20d5848c-4d61-4b82-a44f-205adc37321f'
            }
        }

        $r = Test-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1'
        $r.RoleAssignmentsLegacyScoped | Should -Be @('AppMailSend-Contoso')
        $r.RoleAssignmentsMissing | Should -Be @('AppMailSend-Contoso')
        $r.IsValid | Should -BeFalse
        ($r.Missing -join ';') | Should -Match 'Set-RBAC4AppEntry'
    }

    It 'validates a -ScopeKind Recipients setup without any group' {
        Mock -ModuleName EXORBACforAppManagement Get-Recipient { [pscustomobject]@{ PrimarySmtpAddress = $Identity; Name = $Identity } }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementScope { [pscustomobject]@{ Name = 'MSRAo1P-Contoso'; RecipientFilter = "(PrimarySmtpAddress -eq 'alice@contoso.com') -or (PrimarySmtpAddress -eq 'bob@contoso.com')" } }

        $r = Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -ScopeKind Recipients -ScopeRecipients 'bob@contoso.com','alice@contoso.com'
        $r.ScopeGroupName | Should -BeNullOrEmpty
        $r.AccessGroupType | Should -BeNullOrEmpty
        $r.ManagementScopeFilterMatches | Should -BeTrue
        $r.IsValid | Should -BeTrue
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Get-UnifiedGroup -Times 0
    }

    It 'does not count an assignment scoped to a different group' {
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment {
            [pscustomobject]@{
                Name                      = $Identity
                Role                      = 'Application Mail.Send'
                RoleAssigneeName          = 'Contoso_SP'
                RecipientWriteScope       = 'Group'
                CustomRecipientWriteScope = $null
                CustomResourceScope       = 'Other-Scope_20d5848c-4d61-4b82-a44f-205adc37321f'
                Identity                  = $Identity
            }
        }

        $r = Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1'
        $r.RoleAssignmentsMissing | Should -Be @('AppMailSend-Contoso')
        $r.IsValid | Should -BeFalse
    }

    It 'verifies group membership when -Members is supplied' {
        Mock -ModuleName EXORBACforAppManagement Get-Recipient { [pscustomobject]@{ PrimarySmtpAddress = 'shared@contoso.com'; Name = 'shared' } }
        Mock -ModuleName EXORBACforAppManagement Get-UnifiedGroupLinks { @([pscustomobject]@{ PrimarySmtpAddress = 'shared@contoso.com'; Name = 'shared' }) }

        $r = Test-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1' -Members 'shared@contoso.com'
        $r.MembersPresent | Should -Be @('shared@contoso.com')
        $r.MembersMissing | Should -BeNullOrEmpty
        $r.IsValid | Should -BeTrue
    }

    It 'flags a member that is not in the group' {
        Mock -ModuleName EXORBACforAppManagement Get-Recipient { [pscustomobject]@{ PrimarySmtpAddress = 'missing@contoso.com'; Name = 'missing' } }
        Mock -ModuleName EXORBACforAppManagement Get-UnifiedGroupLinks { @() }

        $r = Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1' -Members 'missing@contoso.com'
        $r.MembersMissing | Should -Be @('missing@contoso.com')
        $r.IsValid | Should -BeFalse
        $r.Missing | Should -Contain "Group member 'missing@contoso.com'"
    }

    It 'records an error and is not valid when the service principal cannot be resolved' {
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { @() }

        $r = Test-RBAC4AppEntry -AppId '33333333-3333-3333-3333-333333333333'
        $r.ServicePrincipalExists | Should -BeFalse
        $r.IsValid | Should -BeFalse
        $r.Errors.Count | Should -BeGreaterThan 0
    }
}

Describe 'Test-RBAC4AppEntry -AccessGroupType' {
    BeforeEach {
        Mock -ModuleName EXORBACforAppManagement Get-ConnectionInformation { [pscustomobject]@{ TenantId = 'tenant-1'; UserPrincipalName = 'admin@contoso.com' } }
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { @($script:ExoSp) }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment {
            if ($Identity -eq 'AppMailSend-Contoso') {
                [pscustomobject]@{
                    Name                      = $Identity
                    Role                      = 'Application Mail.Send'
                    RoleAssigneeName          = 'Contoso_SP'
                    RecipientWriteScope       = 'CustomRecipientScope'
                    CustomRecipientWriteScope = $null
                    CustomResourceScope       = 'MSRAo1P-Contoso'
                }
            }
        }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementScope { $script:ScopeObj }
    }

    It 'DistributionList: reads existence via Get-DistributionGroup and membership via Get-DistributionGroupMember' {
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroup { [pscustomobject]@{ DisplayName = 'Um365RAo1-Contoso'; Identity = 'Um365RAo1-Contoso'; DistinguishedName = $script:GroupDn } }
        Mock -ModuleName EXORBACforAppManagement Get-Recipient { [pscustomobject]@{ PrimarySmtpAddress = 'shared@contoso.com'; Name = 'shared' } }
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroupMember { @([pscustomobject]@{ PrimarySmtpAddress = 'shared@contoso.com'; Name = 'shared' }) }

        $r = Test-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -AccessGroupType DistributionList -Members 'shared@contoso.com'

        $r.AccessGroupType | Should -Be 'DistributionList'
        $r.ScopeGroupExists | Should -BeTrue
        $r.MembersPresent | Should -Be @('shared@contoso.com')
        $r.IsValid | Should -BeTrue
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Get-DistributionGroup -Times 1
        Should -Invoke -ModuleName EXORBACforAppManagement -CommandName Get-DistributionGroupMember -Times 1
    }


    It 'CloudMailEnabledSecurityGroup (default): reports a group without send restriction as a warning, not as invalid' {
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroup { [pscustomobject]@{ DisplayName = 'USRACo1P-Contoso'; Identity = 'USRACo1P-Contoso'; DistinguishedName = $script:GroupDn; AcceptMessagesOnlyFromSendersOrMembers = @() } }
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroupMember { @() }

        $r = Test-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -WarningAction SilentlyContinue

        $r.AccessGroupType | Should -Be 'CloudMailEnabledSecurityGroup'
        $r.ScopeGroupName | Should -Be 'USRACo1P-Contoso'
        $r.ScopeGroupExists | Should -BeTrue
        $r.SendRestricted | Should -BeFalse
        ($r.Warnings -join ';') | Should -Match "Scope group 'USRACo1P-Contoso' has no send restriction"
        $r.Missing | Should -BeNullOrEmpty
        $r.IsValid | Should -BeTrue
    }

    It 'CloudMailEnabledSecurityGroup: reports a restricted group as SendRestricted without a warning' {
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroup { [pscustomobject]@{ DisplayName = 'USRACo1P-Contoso'; Identity = 'USRACo1P-Contoso'; DistinguishedName = $script:GroupDn; AcceptMessagesOnlyFromSendersOrMembers = @('GraphAPI-Dummy-owner') } }
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroupMember { @() }

        $r = Test-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso'

        $r.SendRestricted | Should -BeTrue
        ($r.Warnings -join ';') | Should -Not -Match 'send restriction'
    }

    It 'pre-0.9.0 guard: warns (LegacyGroupName) when only the UDLRAo1P list exists and the defaults are used' {
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroup {
            if ($Identity -eq 'UDLRAo1P-Contoso') { [pscustomobject]@{ DisplayName = $Identity; Identity = $Identity; DistinguishedName = $script:GroupDn; AcceptMessagesOnlyFromSendersOrMembers = @('GraphAPI-Dummy-owner') } }
        }
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroupMember { @() }

        $r = Test-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -WarningAction SilentlyContinue

        $r.LegacyGroupName | Should -Be 'UDLRAo1P-Contoso'
        $r.ScopeGroupName | Should -Be 'USRACo1P-Contoso'
        ($r.Warnings -join ';') | Should -Match "Scope group 'UDLRAo1P-Contoso' \(a DistributionList, the default before 0\.9\.0\).*-AccessGroupType DistributionList"
        $r.IsValid | Should -BeFalse
    }

    It 'pre-0.9.0 guard: does not apply with an explicit -AccessGroupType DistributionList' {
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroup {
            if ($Identity -eq 'UDLRAo1P-Contoso') { [pscustomobject]@{ DisplayName = $Identity; Identity = $Identity; DistinguishedName = $script:GroupDn; AcceptMessagesOnlyFromSendersOrMembers = @('GraphAPI-Dummy-owner') } }
        }
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroupMember { @() }

        $r = Test-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -AccessGroupType DistributionList

        $r.LegacyGroupName | Should -BeNullOrEmpty
        $r.ScopeGroupName | Should -Be 'UDLRAo1P-Contoso'
        $r.ScopeGroupExists | Should -BeTrue
        ($r.Warnings -join ';') | Should -Not -Match 'default before 0\.9\.0'
    }

    It 'HybridMailEnabledSecurityGroup: reads existence via Get-Recipient and flags the named group when missing' {
        Mock -ModuleName EXORBACforAppManagement Get-Recipient { }   # group not found

        $r = Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType HybridMailEnabledSecurityGroup -AccessGroupName 'OnPrem-Scope'

        $r.ScopeGroupName | Should -Be 'OnPrem-Scope'
        $r.ScopeGroupExists | Should -BeFalse
        $r.Missing | Should -Contain "HybridMailEnabledSecurityGroup 'OnPrem-Scope'"
    }

    It 'HybridMailEnabledSecurityGroup: flags a recipient that is not a security group as missing' {
        Mock -ModuleName EXORBACforAppManagement Get-Recipient { [pscustomobject]@{ RecipientTypeDetails = 'UserMailbox'; DisplayName = 'someone' } }

        $r = Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType HybridMailEnabledSecurityGroup -AccessGroupName 'someone'

        $r.ScopeGroupExists | Should -BeFalse
        ($r.Missing -join ';') | Should -Match "wrong recipient type 'UserMailbox'"
        $r.IsValid | Should -BeFalse
    }

    It 'HybridMailEnabledSecurityGroup: errors when -AccessGroupName is omitted' {
        $r = Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -AccessGroupType HybridMailEnabledSecurityGroup
        ($r.Errors -join ';') | Should -Match 'AccessGroupName is required'
    }

    It 'throws (terminating) for invalid parameter combinations instead of returning an Errors entry' {
        { Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -ManagementScopeName 'a' -ManagementScopePrefix 'b' } | Should -Throw '*cannot be used together*'
        { Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -ScopeKind Recipients } | Should -Throw '*-ScopeRecipients is required*'
        { Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -ScopeKind Filter } | Should -Throw '*-ScopeFilter is required*'
    }
}

Describe 'Test-RBAC4AppEntry validation and failure paths' {
    BeforeEach {
        Mock -ModuleName EXORBACforAppManagement Get-ConnectionInformation { [pscustomobject]@{ TenantId = 'tenant-1'; UserPrincipalName = 'admin@contoso.com' } }
        Mock -ModuleName EXORBACforAppManagement Get-UnifiedGroup { [pscustomobject]@{ DisplayName = 'Um365RAo1-Contoso'; Identity = 'Um365RAo1-Contoso'; DistinguishedName = $script:GroupDn } }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementScope { $script:ScopeObj }
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { @($script:ExoSp) }
        # Non-parameter-filtered so individual It blocks can fully override it (a parameter-filtered
        # mock would otherwise keep matching ahead of a plain override).
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment {
            if ($Identity -eq 'AppMailSend-Contoso') {
                [pscustomobject]@{
                    Name                      = $Identity
                    Role                      = 'Application Mail.Send'
                    RoleAssigneeName          = 'Contoso_SP'
                    RecipientWriteScope       = 'CustomRecipientScope'
                    CustomRecipientWriteScope = $null
                    CustomResourceScope       = 'MSRAo1P-Contoso'
                    Identity                  = $Identity
                }
            }
        }
    }

    It 'throws for <Name>' -TestCases @(
        @{ Name = 'scope name together with prefix';     Splat = @{ ManagementScopeName = 'x'; ManagementScopePrefix = 'y' }; Message = '*cannot be used together*' }
        @{ Name = 'Recipients without -ScopeRecipients'; Splat = @{ ScopeKind = 'Recipients' };                            Message = '*-ScopeRecipients is required*' }
        @{ Name = 'Filter without -ScopeFilter';         Splat = @{ ScopeKind = 'Filter' };                                Message = '*-ScopeFilter is required*' }
        @{ Name = 'RecipientGroupScope with Tag';        Splat = @{ ScopeKind = 'Tag'; AssignmentScope = 'RecipientGroupScope' }; Message = '*can only be used with -ScopeKind Group*' }
    ) {
        param($Splat, $Message)
        { Test-RBAC4AppEntry -RegisteredAppName 'Contoso' @Splat } | Should -Throw $Message
    }

    It 'still validates when the tenant id cannot be read' {
        Mock -ModuleName EXORBACforAppManagement Get-ConnectionInformation { throw 'not connected' }
        $r = Test-RBAC4AppEntry -AssignmentScope ManagementScope -RegisteredAppName 'Contoso' -AccessGroupType M365Group -GroupPrefix 'Um365RAo1'
        $r.TenantId | Should -BeNullOrEmpty
        $r.IsValid | Should -BeTrue
    }

    It 'warns and reports a filter mismatch when the expected filter cannot be built' {
        # No recipient resolves, so ConvertTo-RBAC4AppRecipientFilter refuses to build an empty filter.
        Mock -ModuleName EXORBACforAppManagement Get-Recipient { }
        $r = Test-RBAC4AppEntry -RegisteredAppName 'Contoso' -ScopeKind Recipients -ScopeRecipients 'ghost@contoso.com'

        ($r.Warnings -join ';') | Should -Match 'Could not build the expected management scope filter'
        $r.ManagementScopeFilterMatches | Should -BeFalse
        $r.IsValid | Should -BeFalse
    }

    It 'records an error when the service principal cannot be resolved' {
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { @() }
        $r = Test-RBAC4AppEntry -RegisteredAppName 'Nobody'
        ($r.Errors -join ';') | Should -Match 'No Exchange Online service principal found'
        $r.IsValid | Should -BeFalse
    }
}

Describe 'Test-RBAC4AppEntry assignee match' {
    It "does not accept an assignment held by <Case>" -ForEach @(
        @{ Case = 'an application whose name contains this one'; Other = 'MailArchiver_SP'; Assignee = 'MailArchiver_SP' }
        @{ Case = 'a name two applications share'; Other = 'Mail_SP'; Assignee = 'Mail_SP' }
        @{ Case = 'no identifiable assignee'; Other = 'MailArchiver_SP'; Assignee = '' }
    ) {
        $script:directory = @(
            [pscustomobject]@{ DisplayName = 'Mail_SP'; AppId = 'aaaaaaaa-1111-1111-1111-111111111111'; ObjectId = 'aaaaaaaa-2222-2222-2222-222222222222' }
            [pscustomobject]@{ DisplayName = $Other; AppId = 'bbbbbbbb-1111-1111-1111-111111111111'; ObjectId = 'bbbbbbbb-2222-2222-2222-222222222222' }
        )
        $script:held = [pscustomobject]@{ Name = 'AppMailSend-Mail'; Role = 'Application Mail.Send'; RoleAssigneeType = 'ServicePrincipal'; RoleAssigneeName = $Assignee; RecipientWriteScope = 'Group'; CustomRecipientWriteScope = $null; CustomResourceScope = 'USRACo1P-Mail_20d5848c-4d61-4b82-a44f-205adc37321f' }
        Mock -ModuleName EXORBACforAppManagement Get-ConnectionInformation { [pscustomobject]@{ TenantId = 'tenant-1' } }
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { $script:directory }
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroup { [pscustomobject]@{ Name = 'g'; DistinguishedName = 'CN=g'; RequireSenderAuthenticationEnabled = $true; AcceptMessagesOnlyFromSendersOrMembers = @('o') } }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { $script:held }

        $r = Test-RBAC4AppEntry -AppId 'aaaaaaaa-1111-1111-1111-111111111111' -WarningAction SilentlyContinue
        $r.IsValid | Should -BeFalse
        $r.RoleAssignmentsMissing | Should -Be @('AppMailSend-Mail')
        $r.Warnings -join ';' | Should -Match 'not to this application'

        $script:held.RoleAssigneeName = 'aaaaaaaa-2222-2222-2222-222222222222'
        (Test-RBAC4AppEntry -AppId 'aaaaaaaa-1111-1111-1111-111111111111').IsValid | Should -BeTrue
    }
}

Describe 'Test-RBAC4AppEntry disabled assignment' {
    It 'reports a disabled assignment as not valid' {
        Mock -ModuleName EXORBACforAppManagement Get-ConnectionInformation { [pscustomobject]@{ TenantId = 'tenant-1' } }
        Mock -ModuleName EXORBACforAppManagement Get-ServicePrincipal { [pscustomobject]@{ DisplayName = 'Mail_SP'; AppId = 'aaaaaaaa-1111-1111-1111-111111111111'; ObjectId = 'aaaaaaaa-2222-2222-2222-222222222222' } }
        Mock -ModuleName EXORBACforAppManagement Get-DistributionGroup { [pscustomobject]@{ Name = 'g'; RequireSenderAuthenticationEnabled = $true; AcceptMessagesOnlyFromSendersOrMembers = @('o') } }
        Mock -ModuleName EXORBACforAppManagement Get-ManagementRoleAssignment { [pscustomobject]@{ Name = 'AppMailSend-Mail'; Role = 'Application Mail.Send'; RoleAssigneeType = 'ServicePrincipal'; RoleAssigneeName = 'aaaaaaaa-2222-2222-2222-222222222222'; RecipientWriteScope = 'Group'; CustomRecipientWriteScope = $null; CustomResourceScope = 'USRACo1P-Mail_20d5848c-4d61-4b82-a44f-205adc37321f'; Enabled = $false } }

        $r = Test-RBAC4AppEntry -AppId 'aaaaaaaa-1111-1111-1111-111111111111'
        $r.IsValid | Should -BeFalse
        $r.RoleAssignmentsDisabled | Should -Be @('AppMailSend-Mail')
        $r.Missing -join ';' | Should -Match 'is disabled'
    }
}
