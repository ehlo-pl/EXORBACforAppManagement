function Update-RBAC4AppRoleAssignmentScope {
    # Removes a role assignment and recreates it with another scope, under the same name. When the
    # recreation fails, the original assignment is put back. Always throws in that case, saying
    # whether the application still has its original access.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Set-RBAC4AppEntry owns the ShouldProcess check.')]
    [CmdletBinding()]
    param(
        # The current Get-ManagementRoleAssignment object.
        [Parameter(Mandatory)]
        [psobject] $Assignment,

        [Parameter(Mandatory)]
        [string] $App,

        [Parameter(Mandatory)]
        [string] $Role,

        # RecipientGroupScope or CustomResourceScope for the new assignment.
        [Parameter(Mandatory)]
        [hashtable] $ScopeArgument
    )

    $name = [string]$Assignment.Name
    $groupName = Resolve-RBAC4AppScopeGroupName -Assignment $Assignment
    $originalScope = if ([string]$Assignment.RecipientWriteScope -eq 'Group' -and $groupName) { @{ RecipientGroupScope = $groupName } }
    elseif ($Assignment.CustomResourceScope) { @{ CustomResourceScope = [string]$Assignment.CustomResourceScope } }
    elseif ($Assignment.CustomRecipientWriteScope) { @{ CustomResourceScope = [string]$Assignment.CustomRecipientWriteScope } }
    # Without a known scope it could not be put back; recreating it unscoped would widen the access.
    if (-not $originalScope) { throw "its current scope could not be determined, so it was left unchanged instead of being recreated." }

    Remove-ManagementRoleAssignment -Identity $name -Confirm:$false -ErrorAction Stop
    try {
        $null = New-ManagementRoleAssignment -App $App -Role $Role @ScopeArgument -Name $name -ErrorAction Stop
    }
    catch {
        $createError = $_.Exception.Message
        try {
            $null = New-ManagementRoleAssignment -App $App -Role $Role @originalScope -Name $name -ErrorAction Stop
        }
        catch {
            throw "the assignment was REMOVED and could not be recreated ($createError) or restored ($($_.Exception.Message)); the application no longer has this role."
        }
        throw "recreating it with the new scope failed ($createError); the original assignment was restored."
    }
}
