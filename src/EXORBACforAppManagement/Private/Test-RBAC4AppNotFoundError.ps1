function Test-RBAC4AppNotFoundError {
    # Does this error mean "the object does not exist"? Anything not recognized (including localized
    # messages) is $false, so callers treat it as a failed read.
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.ErrorRecord] $ErrorRecord
    )

    # A missing cmdlet is an unusable session, not a missing object.
    if ($ErrorRecord.Exception -is [System.Management.Automation.CommandNotFoundException]) { return $false }
    $text = '{0} {1} {2}' -f $ErrorRecord.FullyQualifiedErrorId, $ErrorRecord.Exception.GetType().Name, $ErrorRecord.Exception.Message
    return ($text -match "ObjectNotFound|(couldn.t|could not|cannot|can.t) be found|(was |is )?not found|(doesn.t|does not) exist")
}
