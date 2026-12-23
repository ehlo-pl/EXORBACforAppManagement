function Assert-RBAC4AppNoNameCollision {
    # Generated names are sanitized and truncated, so two applications ("Mail App" / "Mail.App", or
    # two with the same display name) can derive the same role assignment, scope group and management
    # scope. Throws when any of them is already in use by another application. Call it before the
    # first change: adding members to the other application's group would widen its access.
    #
    # Pass -GroupName / -ManagementScopeName only for generated names. A name the caller chose
    # explicitly may be shared on purpose.
    #
    # Fails closed: both directory reads use -ErrorAction Stop.
    [CmdletBinding()]
    param(
        # AppId / Id / DisplayName, as returned by Resolve-RBAC4AppServicePrincipal.
        [Parameter(Mandatory)]
        [psobject] $Application,

        [Parameter()]
        [AllowEmptyCollection()]
        [string[]] $AssignmentName = @(),

        [Parameter()]
        [AllowEmptyCollection()]
        [string[]] $GroupName = @(),

        [Parameter()]
        [AllowEmptyCollection()]
        [string[]] $ManagementScopeName = @()
    )

    $allAssignments = @(Get-ManagementRoleAssignment -ErrorAction Stop | Where-Object { $_ })
    if ($allAssignments.Count -eq 0) { return }

    $groups = @($GroupName | Where-Object { $_ })
    $scopes = @($ManagementScopeName | Where-Object { $_ })
    $index = $null
    $cache = @{}
    $conflicts = @(foreach ($assignment in $allAssignments) {
            $name = [string]$assignment.Name
            $boundGroup = [string](Resolve-RBAC4AppScopeGroupName -Assignment $assignment)
            $boundScopes = @([string]$assignment.CustomResourceScope, [string]$assignment.CustomRecipientWriteScope)

            $usedAs = if ($name -in $AssignmentName) { "role assignment '$name'" }
            elseif ($boundGroup -and $boundGroup -in $groups) { "scope group '$boundGroup' (role assignment '$name')" }
            else {
                $boundScope = $boundScopes | Where-Object { $_ -and $_ -in $scopes } | Select-Object -First 1
                if ($boundScope) { "management scope '$boundScope' (role assignment '$name')" }
            }
            if (-not $usedAs) { continue }

            if (-not $index) { $index = Get-RBAC4AppServicePrincipalIndex }
            if (-not (Test-RBAC4AppAssignmentOwner -Assignment $assignment -Application $Application -Index $index -AllAssignments $allAssignments -Cache $cache)) {
                "$usedAs, assigned to '$([string]$assignment.RoleAssigneeName)'"
            }
        })

    if ($conflicts.Count -gt 0) {
        throw ("Name collision: names generated for application '{0}' ({1}) are already used by another application or an assignee that could not be identified: {2}. Nothing was changed. Give the application a distinct display name (the Exchange Online service principal's DisplayName, or Application.DisplayName in a config file) and retry." -f $Application.DisplayName, $Application.AppId, ($conflicts -join '; '))
    }
}
