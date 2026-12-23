function Add-RBAC4AppScopeGroupMember {
    # Adds one recipient to a module-managed scope group and returns 'Added' or 'AlreadyPresent'.
    # Exchange Online reports an existing member as an error, and a membership read can lag behind a
    # group created moments ago, so that error is not a failure. Any other error is thrown.
    # The caller owns the ShouldProcess check.
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $AccessGroupType,

        [Parameter(Mandatory)]
        [string] $GroupName,

        [Parameter(Mandatory)]
        [string] $Member
    )

    try {
        if ($AccessGroupType -in $script:RBAC4AppDistributionGroupTypes) {
            $null = Add-DistributionGroupMember -Identity $GroupName -Member $Member -BypassSecurityGroupManagerCheck -ErrorAction Stop
        }
        else {
            $null = Add-UnifiedGroupLinks -Identity $GroupName -LinkType Members -Links $Member -ErrorAction Stop
        }
    }
    catch {
        if ("$($_.FullyQualifiedErrorId) $($_.Exception.Message)" -match 'MemberAlreadyExists|already a member') { return 'AlreadyPresent' }
        throw
    }
    'Added'
}
