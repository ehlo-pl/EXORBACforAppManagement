#requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:scriptPath = Join-Path $PSScriptRoot '..' 'utils' 'compare-RAgrantedVsProtected.ps1'
    $script:stubs = 'Get-ConnectionInformation', 'Get-MgContext', 'Get-ApplicationAccessPolicy', 'Get-MgServicePrincipal', 'Get-MgApplication', 'Get-MgServicePrincipalAppRoleAssignment'
    function global:Get-ConnectionInformation { [CmdletBinding()] param() 'connected' }
    function global:Get-MgContext { [CmdletBinding()] param() 'connected' }
    function global:Get-ApplicationAccessPolicy { [CmdletBinding()] param() }
    function global:Get-MgServicePrincipal {
        [CmdletBinding()] param([switch]$All, $Property)
        [pscustomobject]@{ Id = 'sp-app'; AppId = 'app-1'; DisplayName = 'Demo'; AppRoles = @() }
        # The well-known application id of Microsoft Graph, the same in every tenant.
        [pscustomobject]@{ Id = 'sp-graph'; AppId = '00000003-0000-0000-c000-000000000000'; DisplayName = 'Microsoft Graph'; AppRoles = @(
                'Mail.ReadWrite', 'Mail.ReadBasic', 'MailboxSettings.Read', 'User.Read.All' | ForEach-Object { [pscustomobject]@{ Id = "role-$_"; Value = $_ } }) }
    }
    function global:Get-MgApplication { [CmdletBinding()] param([switch]$All, $Property) [pscustomobject]@{ Id = 'app-obj'; AppId = 'app-1'; DisplayName = 'Demo' } }
    function global:Get-MgServicePrincipalAppRoleAssignment {
        [CmdletBinding()] param($ServicePrincipalId, [switch]$All)
        'Mail.ReadWrite', 'Mail.ReadBasic', 'MailboxSettings.Read', 'User.Read.All' | ForEach-Object { [pscustomobject]@{ ResourceId = 'sp-graph'; AppRoleId = "role-$_" } }
    }
}

AfterAll {
    foreach ($name in $script:stubs) { Remove-Item "Function:\global:$name" -ErrorAction SilentlyContinue }
}

Describe 'compare-RAgrantedVsProtected.ps1' {
    It 'reports unrestricted Microsoft Graph mailbox permissions as high risk, and only those' {
        $csv = Join-Path $TestDrive 'report.csv'
        & $script:scriptPath -CsvPath $csv 6>$null
        $report = Import-Csv $csv
        @($report | Where-Object MailboxScopeStatus -Like 'HIGH RISK*').PermissionGranted | Should -Be @('Mail.ReadWrite', 'Mail.ReadBasic', 'MailboxSettings.Read')
        ($report | Where-Object PermissionGranted -EQ 'User.Read.All').MailboxScopeStatus | Should -BeLike 'N/A*'
    }
}
