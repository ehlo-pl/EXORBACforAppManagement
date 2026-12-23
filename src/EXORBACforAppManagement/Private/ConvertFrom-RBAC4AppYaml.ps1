function ConvertFrom-RBAC4AppYaml {
    # Reads the YAML config schema (docs/SCHEMA.md): top-level sections holding scalars and lists of
    # scalars. State files are written by hand, so the common YAML forms are supported - plain,
    # single- and double-quoted scalars, block and [flow] lists, trailing comments - and everything
    # else fails with its line number. Nothing is skipped silently: an ignored line could mean a
    # wrong role or an empty member list.
    param(
        [Parameter(Mandatory)]
        [string] $Content,

        # Return the values exactly as written in the file (absent keys stay '' / empty lists, and
        # Members/BootstrapMember are only present when the file has them) instead of completing
        # them with defaults. Unknown keys are warnings instead of errors. Used by
        # src/utils/Export-RBAC4AppStateReport.ps1.
        [switch] $Raw
    )

    # Reads one scalar at the start of -Text: { Value; Rest }. -InList also ends a plain scalar at
    # ',' or ']'.
    function Read-RBAC4AppYamlScalar([string] $Text, [int] $LineNumber, [switch] $InList) {
        $text = $Text.TrimStart()
        if ($text.StartsWith('"')) {
            $builder = [System.Text.StringBuilder]::new()
            for ($i = 1; $i -lt $text.Length; $i++) {
                if ($text[$i] -eq '"') { return @{ Value = $builder.ToString(); Rest = $text.Substring($i + 1) } }
                if ($text[$i] -eq '\' -and ($i + 1) -lt $text.Length) {
                    $i++
                    $escaped = switch -CaseSensitive ([string]$text[$i]) { 'n' { "`n" } 'r' { "`r" } 't' { "`t" } default { $_ } }
                    [void]$builder.Append($escaped)
                }
                else { [void]$builder.Append($text[$i]) }
            }
            throw "Line ${LineNumber}: missing closing double quote."
        }
        if ($text.StartsWith("'")) {
            if ($text -notmatch "^'((?:[^']|'')*)'(.*)$") { throw "Line ${LineNumber}: missing closing single quote." }
            return @{ Value = $Matches[1].Replace("''", "'"); Rest = $Matches[2] }
        }
        if ($text -match '^[|>&*!%@`{}\[\]]') {
            throw "Line ${LineNumber}: unsupported YAML syntax at '$text'. Put the value in quotes if it is meant literally."
        }
        $length = $text.Length
        for ($i = 0; $i -lt $text.Length; $i++) {
            if ($InList -and $text[$i] -in @([char]',', [char]']')) { $length = $i; break }
            # A comment; the whitespace before it stays in Rest.
            if ($text[$i] -eq '#' -and $i -eq 0) { return @{ Value = ''; Rest = '' } }
            if ($text[$i] -eq '#' -and [char]::IsWhiteSpace($text[$i - 1])) { $length = $i - 1; break }
        }
        $value = $text.Substring(0, $length).Trim()
        if ($value -cin @('~', 'null')) { $value = '' }
        @{ Value = $value; Rest = $text.Substring($length) }
    }

    function Assert-RBAC4AppYamlLineEnd([string] $Rest, [int] $LineNumber) {
        if ($Rest -notmatch '^\s*$|^\s+#') { throw "Line ${LineNumber}: unexpected text after the value: '$($Rest.Trim())'." }
    }

    function Read-RBAC4AppYamlFlowList([string] $Text, [int] $LineNumber) {
        $items = [System.Collections.Generic.List[string]]::new()
        $rest = $Text.TrimStart().Substring(1)
        while ($true) {
            $rest = $rest.TrimStart()
            if ($rest.StartsWith(']')) {
                Assert-RBAC4AppYamlLineEnd $rest.Substring(1) $LineNumber
                return , $items
            }
            $item = Read-RBAC4AppYamlScalar $rest $LineNumber -InList
            $rest = $item.Rest.TrimStart()
            if (-not $item.Value -or $rest -notmatch '^[,\]]') { throw "Line ${LineNumber}: invalid list; expected [item, item] on one line." }
            $items.Add($item.Value)
            if ($rest.StartsWith(',')) { $rest = $rest.Substring(1) }
        }
    }

    $newList = { , [System.Collections.Generic.List[string]]::new() }
    $config = [pscustomobject]@{
        SchemaVersion = ''
        Application   = [pscustomobject]@{
            AppId       = ''
            SpObjectId  = ''
            DisplayName = ''
            TenantId    = ''
        }
        Rbac          = [pscustomobject]@{
            Roles           = & $newList
            ChangeReference = ''
        }
        RbacScope     = [pscustomobject]@{
            AccessGroupType = ''
            GroupPrefix     = ''
            AccessGroupName = ''
            ManagedBy       = & $newList
            ScopeKind             = ''
            AssignmentScope       = ''
            ManagementScopeName   = ''
            ManagementScopePrefix = ''
            ScopeRecipients       = & $newList
            ScopeTagAttribute     = ''
            ScopeTagValue         = ''
            ScopeFilter           = ''
            SeparateScopePerRole  = ''
        }
        Metadata      = [pscustomobject]@{
            ChangeReference             = ''
            OwnerUsername               = ''
            OwnerDisplayName            = ''
            TechnicalContactUsername    = ''
            TechnicalContactDisplayName = ''
            PCode                       = ''
            CmdbId                      = ''
            Description                 = ''
            NetworkAccessIP4Range       = ''
            NetworkAccessIP6Range       = ''
            NetworkAccessLocation       = ''
        }
        ConversionResult = [pscustomobject]@{
            AppId              = ''
            ResolvedDisplay    = ''
            AccessRight        = ''
            ScopeGroup         = ''
            DerivedRoles       = & $newList
            SkippedPermissions = & $newList
            ConfigPath         = ''
        }
        Runtime       = [pscustomobject]@{
            GeneratedAt         = ''
            OperatorUsername    = ''
            OperatorMachineName = ''
            CollectedErrors  = & $newList
            CollectedWarnings = & $newList
        }
    }
    # Another schema version has another layout: return only the version, which every caller rejects
    # with a clearer message than a parse error.
    if ($Content -match '(?m)^SchemaVersion\s*:\s*["'']?([\w.-]+)' -and $Matches[1] -ne $script:RBAC4AppConfigSchemaVersion) {
        $config.SchemaVersion = $Matches[1]
        if ($Raw) { return $config }
        return Complete-RBAC4AppConfig -Config $config
    }

    $sections = @('Application', 'Rbac', 'RbacScope', 'Metadata', 'ConversionResult', 'Runtime')
    # Only present on the result when the file has them: an empty value is an explicit override.
    $optionalKeys = @{ 'RbacScope.Members' = 'List'; 'RbacScope.BootstrapMember' = 'Scalar' }

    $section = $null
    $list = $null          # the list that "- item" lines belong to
    $skipping = $false     # inside an unknown key or section
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $unknown = [System.Collections.Generic.List[string]]::new()
    $lineNumber = 0

    foreach ($line in ($Content.TrimStart([char]0xFEFF) -split '\r?\n')) {
        $lineNumber++
        if ($line -match '^\s*(#|$)' -or $line -match '^(---|\.\.\.)\s*$') { continue }

        if ($line -match '^\s*-(?:\s+(.*))?$') {
            $itemText = [string]$Matches[1]
            if ($skipping) { continue }
            if ($null -eq $list) { throw "Line ${lineNumber}: list item outside a list: '$($line.Trim())'." }
            $item = Read-RBAC4AppYamlScalar $itemText $lineNumber
            Assert-RBAC4AppYamlLineEnd $item.Rest $lineNumber
            if ($item.Value) { $list.Add($item.Value) }
            continue
        }

        if ($line -notmatch '^(\s*)([\w.-]+)\s*:(?:\s+(.*))?$') { throw "Line ${lineNumber}: expected 'Key: value' or '- item', found '$($line.Trim())'." }
        $indented = $Matches[1].Length -gt 0
        $key = $Matches[2]
        $text = ([string]$Matches[3]).Trim()
        $isEmpty = -not $text -or $text.StartsWith('#')

        if (-not $indented) {
            $section = $null
            $list = $null
            $skipping = $false
            if ($key -in $sections) {
                if (-not $isEmpty -and $text -notmatch '^\{\s*\}\s*(#.*)?$') { throw "Line ${lineNumber}: section '$key' cannot have a value on the same line." }
                if (-not $seen.Add($key)) { throw "Line ${lineNumber}: section '$key' appears more than once." }
                $section = $sections | Where-Object { $_ -eq $key }
                continue
            }
            if ($key -ne 'SchemaVersion') {
                $unknown.Add("line ${lineNumber}: '$key'")
                $skipping = $true
                continue
            }
        }
        elseif ($skipping -and -not $section) { continue }
        elseif (-not $section) { throw "Line ${lineNumber}: '$key' is indented but is not inside a section." }

        $path = if ($section) { "$section.$key" } else { $key }
        $list = $null
        $target = if ($section) { $config.$section } else { $config }
        $kind = if ($optionalKeys.ContainsKey($path)) { $optionalKeys[$path] }
        elseif (-not $target.PSObject.Properties[$key]) { $null }
        elseif ($target.$key -is [string]) { 'Scalar' }
        else { 'List' }
        $skipping = -not $kind
        if ($skipping) {
            $unknown.Add("line ${lineNumber}: '$path'")
            continue
        }
        if (-not $seen.Add($path)) { throw "Line ${lineNumber}: '$path' appears more than once." }

        if ($kind -eq 'List') {
            if ($isEmpty) { $list = [System.Collections.Generic.List[string]]::new() }
            elseif ($text.StartsWith('[')) { $list = Read-RBAC4AppYamlFlowList $text $lineNumber }
            else { throw "Line ${lineNumber}: '$path' must be a list: use [a, b] or one '- item' line per value." }
            $target | Add-Member -NotePropertyName $key -NotePropertyValue $list -Force
            if (-not $isEmpty) { $list = $null }
        }
        else {
            $scalar = Read-RBAC4AppYamlScalar $text $lineNumber
            Assert-RBAC4AppYamlLineEnd $scalar.Rest $lineNumber
            $target | Add-Member -NotePropertyName $key -NotePropertyValue $scalar.Value -Force
        }
    }

    if ($unknown.Count -gt 0) {
        $message = "Unknown key(s) - check the spelling: $($unknown -join '; ')."
        if (-not $Raw) { throw $message }
        Write-Warning -Message $message
    }

    if ($Raw) { return $config }

    # Keys absent from the file take their defaults.
    return Complete-RBAC4AppConfig -Config $config
}
