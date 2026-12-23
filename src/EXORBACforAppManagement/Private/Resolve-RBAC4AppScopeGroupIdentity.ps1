function Resolve-RBAC4AppScopeGroupIdentity {
    # The name a requested scope group really has. New groups get a sanitized name
    # (Format-RBAC4AppSafeName), so 'My Scope_Group' may be an existing group with exactly that name,
    # or one this module created as 'MyScopeGroup'. Order: the exact name if it exists, otherwise the
    # sanitized name (existing or to be created). Every caller must keep using the returned Name.
    #
    # Returns { Name; Changed }. Hybrid groups are only referenced, so their name is never changed.
    # Reads Exchange Online only when sanitizing would change the name.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string] $AccessGroupType,

        [Parameter(Mandatory)]
        [string] $Name
    )

    $safeName = Format-RBAC4AppSafeName -Value $Name -MaxLength $script:RBAC4AppNameMaxLength.Group
    if ($AccessGroupType -eq 'HybridMailEnabledSecurityGroup' -or $safeName -eq $Name -or
        (Get-RBAC4AppScopeGroup -AccessGroupType $AccessGroupType -Name $Name)) {
        return [pscustomobject]@{ Name = $Name; Changed = $false }
    }
    if (-not $safeName) { throw "Group name '$Name' contains no letters, digits or dashes, so no group can be created for it." }
    [pscustomobject]@{ Name = $safeName; Changed = $true }
}
