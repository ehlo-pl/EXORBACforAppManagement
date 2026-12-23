function Export-RBAC4AppSummary {
    # Writes a summary object to <Folder>\<Name>_<timestamp>_<8 hex>.clixml and returns nothing.
    # Only called when the user asked for it: the file holds tenant and mailbox details.
    # Throws on failure; -WhatIf of the caller propagates to New-Item and Export-Clixml.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [psobject] $Summary,

        [Parameter(Mandatory)]
        [string] $Folder,

        [Parameter(Mandatory)]
        [string] $Name
    )

    $directory = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($Folder)
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $directory -Force -Confirm:$false -ErrorAction Stop
    }
    # The random id keeps runs in the same second from colliding on one file.
    $file = '{0}_{1}_{2}.clixml' -f $Name, (Get-Date -Format s).Replace(':', ''), [guid]::NewGuid().ToString('N').Substring(0, 8)
    Export-Clixml -InputObject $Summary -LiteralPath (Join-Path $directory $file) -Confirm:$false -ErrorAction Stop
}
