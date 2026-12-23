function Test-RBAC4AppAssignmentOwner {
    # Does a role assignment belong to the given application (AppId/Id, as returned by
    # Resolve-RBAC4AppServicePrincipal)? Exact, like Remove-RBAC4AppEntry: the assignee is the
    # application's object id or AppId, or resolves to its Exchange Online pointer. Never a substring
    # of a name.
    #
    # Fails closed: an empty or unresolvable assignee, and an assignee name carried by more than one
    # pointer (Entra allows duplicate display names), are not this application's.
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [psobject] $Assignment,

        [Parameter(Mandatory)]
        [psobject] $Application,

        # From Get-RBAC4AppServicePrincipalIndex.
        [Parameter(Mandatory)]
        [psobject] $Index,

        [Parameter()]
        [AllowEmptyCollection()]
        [object[]] $AllAssignments = @(),

        [Parameter()]
        [hashtable] $Cache = @{}
    )

    $assigneeName = [string]$Assignment.RoleAssigneeName
    if (-not $assigneeName) { return $false }
    if ($assigneeName -in @(@([string]$Application.Id, [string]$Application.AppId) | Where-Object { $_ })) { return $true }

    $assignee = Resolve-RBAC4AppAssignee -Assignment $Assignment -Index $Index -AllAssignments $AllAssignments -Cache $Cache
    if (-not (Test-RBAC4AppAssigneeMatch -Assignee $assignee -Application $Application)) { return $false }

    $bareName = $assigneeName -replace '_SP$', ''
    $sameName = @($Index.All | Where-Object { ([string]$_.DisplayName -replace '_SP$', '') -eq $bareName })
    return ($sameName.Count -le 1)
}
