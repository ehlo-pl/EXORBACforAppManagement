<#
.SYNOPSIS
Smoke test for Windows PowerShell 5.1, the minimum version in the module manifest.

.DESCRIPTION
The Pester suite runs on PowerShell 7 only. This script imports the module, writes a config in every
format with New-RBAC4AppConfig, and provisions the YAML and JSON ones with Invoke-RBAC4AppConfig.
Every Graph and Exchange Online cmdlet is a local stub, so no session is needed and nothing is
changed. Throws on the first problem. Also runs on PowerShell 7.

.EXAMPLE
powershell.exe -NoProfile -File ./src/utils/Test-WindowsPowerShell.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

function Assert-Equal($Actual, $Expected, [string] $What) {
    if ("$Actual" -cne "$Expected") { throw "${What}: expected '$Expected', got '$Actual'." }
}

$appId = '11111111-1111-1111-1111-111111111111'
$spId = '22222222-2222-2222-2222-222222222222'
$script:groups = @{}
$script:assignments = @()

function global:Get-MgContext { [pscustomobject]@{ TenantId = '33333333-3333-3333-3333-333333333333' } }
function global:Get-MgServicePrincipal { [CmdletBinding()] param($Filter) [pscustomobject]@{ Id = $spId; AppId = $appId; DisplayName = 'Contoso Mail' } }
function global:Get-ConnectionInformation { [CmdletBinding()] param() [pscustomobject]@{ TenantId = 't'; UserPrincipalName = 'admin@contoso.com' } }
function global:Get-ServicePrincipal { [CmdletBinding()] param() }
function global:New-ServicePrincipal { [CmdletBinding()] param($AppId, $ObjectId, $DisplayName) [pscustomobject]@{ AppId = $AppId; ObjectId = $ObjectId; DisplayName = $DisplayName } }
function global:Get-DistributionGroup { [CmdletBinding()] param($Identity) $script:groups[$Identity] }
function global:New-DistributionGroup {
    [CmdletBinding()] param($Name, $Alias, $DisplayName, $Type, $ManagedBy, $Members, $PrimarySmtpAddress, $Notes, $MemberJoinRestriction, $MemberDepartRestriction)
    $script:groups[$Name] = [pscustomobject]@{ Name = $Name; DisplayName = $Name; Alias = $Name; RecipientTypeDetails = 'MailUniversalSecurityGroup'; DistinguishedName = "CN=$Name"; ManagedBy = $ManagedBy }
    $script:groups[$Name]
}
function global:Set-DistributionGroup { [CmdletBinding()] param($Identity, $RequireSenderAuthenticationEnabled, $AcceptMessagesOnlyFromSendersOrMembers, $HiddenFromAddressListsEnabled, $Description, $MemberJoinRestriction, $MemberDepartRestriction, [switch] $BypassSecurityGroupManagerCheck) }
function global:Get-DistributionGroupMember { [CmdletBinding()] param($Identity, $ResultSize) }
function global:Add-DistributionGroupMember { [CmdletBinding()] param($Identity, $Member, [switch] $BypassSecurityGroupManagerCheck) }
function global:Get-Recipient { [CmdletBinding()] param($Identity) [pscustomobject]@{ Name = $Identity; PrimarySmtpAddress = $Identity; DistinguishedName = "CN=$Identity" } }
function global:Get-ManagementRoleAssignment { [CmdletBinding()] param($Identity, $Role) }
function global:New-ManagementRoleAssignment { [CmdletBinding()] param($App, $Role, $Name, $RecipientGroupScope, $CustomResourceScope) $script:assignments += "$Name|$RecipientGroupScope"; [pscustomobject]@{ Name = $Name } }

$folder = Join-Path ([System.IO.Path]::GetTempPath()) ('rbac4app-smoke-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $folder
try {
    $manifest = Join-Path $PSScriptRoot '..\EXORBACforAppManagement\EXORBACforAppManagement.psd1'
    Import-Module $manifest -Force
    $expected = (Import-PowerShellDataFile $manifest).FunctionsToExport.Count
    Assert-Equal @(Get-Command -Module EXORBACforAppManagement).Count $expected 'Exported functions'

    # A non-ASCII value catches files read with the wrong encoding.
    $description = 'Za' + [char]0x017C + [char]0x00F3 + [char]0x0142 + [char]0x0107
    foreach ($format in 'YAML', 'JSON', 'M365DSC') {
        $files = @(New-RBAC4AppConfig -AppId $appId -Role 'Mail.Send' -Members 'shared@contoso.com' -Description $description -OutputPath $folder -Format $format -Confirm:$false)
        if (-not $files) { throw "New-RBAC4AppConfig -Format $format wrote no file." }
        $script:groups = @{}
        $script:assignments = @()
        $result = Invoke-RBAC4AppConfig -Path $files[0] -SummaryPath (Join-Path $folder 'summary') -Confirm:$false -WarningAction SilentlyContinue
        Assert-Equal ($result.Errors -join '; ') '' "$format errors"
        Assert-Equal ($result.MembersAdded -join ',') 'shared@contoso.com' "$format members"
        Assert-Equal $result.Metadata.Description $description "$format description"
        Assert-Equal ($script:assignments -join ',') 'AppMailSend-ContosoMail|USRACo1P-ContosoMail' "$format role assignment"
    }
    Assert-Equal @(Get-ChildItem (Join-Path $folder 'summary') -Filter *.clixml).Count 3 'Summary files'
}
finally {
    Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Module EXORBACforAppManagement -Force -ErrorAction SilentlyContinue
}

Write-Host "Smoke test passed on PowerShell $($PSVersionTable.PSVersion)." -ForegroundColor Green
