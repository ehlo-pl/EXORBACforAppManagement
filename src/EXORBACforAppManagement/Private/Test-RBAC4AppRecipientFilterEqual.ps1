function Test-RBAC4AppRecipientFilterEqual {
    # Equality for OPATH filters. Exchange Online re-renders a stored filter (extra parentheses,
    # spacing, keyword casing), so differences that cannot change the meaning are ignored: casing,
    # whitespace outside quotes, redundant parentheses, and the grouping of a chain that uses a
    # single operator (all -and, or all -or).
    #
    # Everything else counts as different: quoted values are compared whole, and no precedence is
    # assumed for an unparenthesized mix of -and and -or. An unneeded update is safer than leaving
    # a wider filter in place.
    param(
        [AllowNull()][AllowEmptyString()][string] $Reference,
        [AllowNull()][AllowEmptyString()][string] $Difference
    )

    (ConvertTo-RBAC4AppCanonicalFilter -Filter $Reference) -ceq (ConvertTo-RBAC4AppCanonicalFilter -Filter $Difference)
}

function ConvertTo-RBAC4AppCanonicalFilter {
    # Comparison key for Test-RBAC4AppRecipientFilterEqual; not a usable filter.
    param(
        [AllowNull()][AllowEmptyString()][string] $Filter
    )

    $tokens = @([regex]::Matches([string]$Filter, "'(?:[^']|'')*'|""(?:[^""]|"""")*""|[()]|[^\s()'""]+|['""]") | ForEach-Object {
            $text = $_.Value
            if ($text.Length -ge 2 -and $text[0] -eq "'") { "'" + $text.Substring(1, $text.Length - 2).Replace("''", "'").ToLowerInvariant() }
            elseif ($text.Length -ge 2 -and $text[0] -eq '"') { "'" + $text.Substring(1, $text.Length - 2).Replace('""', '"').ToLowerInvariant() }
            else { $text.ToLowerInvariant() }
        })

    # One frame per open parenthesis. Terms holds { Key; Operator; Parts } nodes and Operators the
    # -and/-or between them; Words collects the comparison being read.
    $newFrame = { @{ Terms = [System.Collections.Generic.List[object]]::new(); Operators = [System.Collections.Generic.List[string]]::new(); Words = [System.Collections.Generic.List[string]]::new() } }
    $closeTerm = {
        param($frame)
        if ($frame.Words.Count -gt 0) {
            $key = "<$($frame.Words -join "`n")>"
            $frame.Terms.Add(@{ Key = $key; Operator = ''; Parts = @($key) })
            $frame.Words.Clear()
        }
    }
    $closeFrame = {
        param($frame)
        . $closeTerm $frame
        if ($frame.Terms.Count -eq 1 -and $frame.Operators.Count -eq 0) { return $frame.Terms[0] }
        $distinct = @($frame.Operators | Select-Object -Unique)
        if ($distinct.Count -eq 1 -and $frame.Operators.Count -eq $frame.Terms.Count - 1) {
            $parts = @(foreach ($term in $frame.Terms) { if ($term.Operator -eq $distinct[0]) { $term.Parts } else { $term.Key } })
            return @{ Key = "($($parts -join " $($distinct[0]) "))"; Operator = $distinct[0]; Parts = $parts }
        }
        $mixed = "[$(@($frame.Terms | ForEach-Object { $_.Key }) -join ' ') | $($frame.Operators -join ' ')]"
        @{ Key = $mixed; Operator = ''; Parts = @($mixed) }
    }

    $stack = [System.Collections.Generic.Stack[object]]::new()
    $current = & $newFrame
    foreach ($token in $tokens) {
        if ($token -ceq '(') {
            $stack.Push($current)
            $current = & $newFrame
        }
        elseif ($token -ceq ')') {
            # Unbalanced: not a filter this can interpret, so only identical token lists are equal.
            if ($stack.Count -eq 0) { return "!$($tokens -join "`n")" }
            $node = & $closeFrame $current
            $current = $stack.Pop()
            if ($current.Words.Count -gt 0) { $current.Words.Add($node.Key) }   # e.g. -not (...)
            else { $current.Terms.Add($node) }
        }
        elseif ($token -cin @('-and', '-or')) {
            . $closeTerm $current
            $current.Operators.Add($token)
        }
        else { $current.Words.Add($token) }
    }
    if ($stack.Count -gt 0) { return "!$($tokens -join "`n")" }
    (& $closeFrame $current).Key
}
