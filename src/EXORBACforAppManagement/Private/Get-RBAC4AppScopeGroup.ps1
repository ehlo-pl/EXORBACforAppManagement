function Get-RBAC4AppScopeGroup {
    # Reads a scope group with the cmdlet for its type. Returns $null only when Exchange Online says
    # the group does not exist; any other failure (throttling, lost session, missing permission) is
    # thrown, so it can never be mistaken for "no such group".
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $AccessGroupType,

        [Parameter(Mandatory)]
        [string] $Name
    )

    try {
        switch ($AccessGroupType) {
            'M365Group' { Get-UnifiedGroup -Identity $Name -ErrorAction Stop }
            'HybridMailEnabledSecurityGroup' { Get-Recipient -Identity $Name -ErrorAction Stop }
            default { Get-DistributionGroup -Identity $Name -ErrorAction Stop }
        }
    }
    catch {
        if (Test-RBAC4AppNotFoundError -ErrorRecord $_) { return $null }
        throw
    }
}
