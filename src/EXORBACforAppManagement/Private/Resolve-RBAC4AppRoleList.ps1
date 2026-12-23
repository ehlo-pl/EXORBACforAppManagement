function Resolve-RBAC4AppRoleList {
    # Normalizes role names (ConvertTo-RBAC4AppRoleName) and throws when any is unknown, so a typo is
    # reported before the first change instead of after some of the roles were assigned.
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [AllowEmptyString()]
        [string[]] $Role
    )

    $roleMap = Get-AppRoleMap
    $normalized = @(foreach ($r in $Role) { ConvertTo-RBAC4AppRoleName -Role $r })
    $unknown = @($normalized | Where-Object { -not $_ -or -not $roleMap.Contains($_) })
    if ($unknown.Count -gt 0) {
        $valid = @($roleMap.Keys | ForEach-Object { $_ -replace '^Application ', '' }) -join ', '
        throw "Unknown application role(s): '$($unknown -join "', '")'. Valid roles: $valid."
    }
    $normalized
}
