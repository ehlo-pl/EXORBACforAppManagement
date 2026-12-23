# Full code review, 2026-12-23

Scope: the whole repository at commit `5b6e315` (`main`, manifest version 0.8.34): module, helper
scripts, tests, build, CI and documentation. The review changed no module behaviour.

## Verdict

**Do not release 0.9.0 until findings 1 to 5 are fixed.** Findings 1 to 3 can give an application
access to the wrong mailboxes, or change another application's access. Finding 4 can break the
default provisioning path. Finding 5 makes an audit script report "no risk" when there is one.

The structure is sound: small single-purpose helpers, a documented error-handling convention, exact
own/foreign matching in `Remove-RBAC4AppEntry`, and careful quoting in the generated DSC scripts.
Most of the serious findings come from two causes:

- **Derived names are treated as identity.** An object found by its generated name is assumed to
  belong to the application, without checking.
- **Some reads fail open.** `-ErrorAction SilentlyContinue` turns "could not read" into "nothing
  there", which convention 5 in `AGENTS.md` forbids.

## How it was checked

| Check | Result |
| --- | --- |
| Pester suite | 661 passed, 0 failed |
| Code coverage | 96.7% (gate: 90%) |
| `build.ps1 -Task Build` | Passed |
| PSScriptAnalyzer 1.25.0 | No errors, 1 warning. Run after the review, on `b0.8.35`. The warning (`DscAuthentication` unused in `Write-RBAC4AppConfigFile.ps1:32`) is a false positive: a script block in the function uses it |
| Windows PowerShell 5.1 | **Not tested**: the machine's execution policy blocks unsigned scripts |
| Live Exchange Online or Graph tenant | **Not tested** |

"Reproduced" means the real module code was run against stubbed Exchange or Graph cmdlets. "By
reading" means the conclusion comes from the code alone.

## Summary

| # | Severity | Finding | Evidence | Status |
| --- | --- | --- | --- | --- |
| 1 | Critical | Two apps with similar names share a group and role assignment | Reproduced | Fixed on `b0.8.35` |
| 2 | Critical | `New-RBAC4AppConfig -Repository` leaks one app's settings into the next | Reproduced | Fixed on `b0.8.35` |
| 3 | High | A changed management scope filter can be treated as unchanged | Reproduced | Fixed on `b0.8.35` |
| 4 | High | Adding an existing member aborts provisioning, including the default path | Reproduced | Fixed on `b0.8.35` |
| 5 | High | The permission audit script uses the wrong Microsoft Graph AppId | By reading | Fixed on `b0.8.35` |
| 6 | High | A deleted scope group can resolve to a different group | Reproduced | Fixed on `b0.8.35` |
| 7 | High | Failed or truncated member reads look like complete ones | Reproduced (failed read) | Fixed on `b0.8.35` |
| 8 | High | `-FailOnError` is ignored for config files holding several configs | Reproduced | Fixed on `b0.8.35` |
| 9 | High | Disabled assignments are exported as enabled and validated as healthy | Reproduced | Fixed on `b0.8.35` |
| 10 | Medium | `Remove-RBAC4AppEntry` skips its member check when the group read fails | Reproduced | Fixed on `b0.8.35` |
| 11 | Medium | Explicit group names with spaces, dots or underscores break | Reproduced | Fixed on `b0.8.35` |
| 12 | Medium | Hand-written YAML is misread without an error | Reproduced | Fixed on `b0.8.35` |
| 13 | Medium | A mistyped role is found only after changes are made | Reproduced | Fixed on `b0.8.35` |
| 14 | Medium | `Set-RBAC4AppEntry` deletes an assignment after any update failure | By reading | Fixed on `b0.8.35` |
| 15 | Medium | Relative output paths can write to the wrong folder | Reproduced | Fixed on `b0.8.35` |
| 16 | Medium | A release tag is not checked against the module version | By reading | Fixed on `b0.8.35` |
| 17 | Low | `-WhatIf` reports members as added | Reproduced | Fixed on `b0.8.35` |
| 18 | Low | Smaller issues | By reading | Fixed on `b0.8.35` |

## Critical

### 1. Two apps with similar names share a group and role assignment

`src/EXORBACforAppManagement/Public/New-RBAC4AppEntry.ps1:567`,
`Set-RBAC4AppEntry.ps1:677`, `Invoke-RBAC4AppConfig.ps1:471`

Generated names drop every character except letters, digits and dashes, then cut to 63 characters.
`Mail App` and `Mail.App` therefore both become `USRACo1P-MailApp` and `AppMailSend-MailApp`. Entra
also allows two apps with identical display names. None of the three functions checks who an
existing assignment belongs to.

Reproduced with app A (`Mail App`) already provisioned:

- `New-RBAC4AppEntry` for app B added `ceo@x` to **app A's** group, so A gained access to that
  mailbox. B got no role. The summary had no errors and listed A's assignment as B's.
- `Set-RBAC4AppEntry` for app B with `-NewGroupName` moved **app A's** assignment to the new group
  and reported `IsValid = True`.

`plans/TODO.md` accepts collisions from truncation. It does not cover this effect on other apps.

**Fix:** resolve the assignee of any existing assignment with `Resolve-RBAC4AppAssignee` and
`Test-RBAC4AppAssigneeMatch`, as `Remove-RBAC4AppEntry` does, and stop if it is another app. Do this
before adding members. Also refuse an existing generated group that another app's assignment uses.
`Test-RBAC4AppEntry.ps1:465` still matches assignees by substring and should use the same helpers.

### 2. `New-RBAC4AppConfig -Repository` leaks one app's settings into the next

`src/EXORBACforAppManagement/Public/New-RBAC4AppConfig.ps1:484-494`

State file values are written into the function's parameter variables. PowerShell does not reset
those between pipeline items, so the next app inherits them.

Reproduced with `'AppOne','AppTwo' | New-RBAC4AppConfig -Repository ...`, where only AppOne has a
state file. AppTwo's config contained AppOne's role (`Application Mail.Read`), group
(`AppOne-Secret`), member (`ceo@x`) and owner. Applying it would give AppTwo access to AppOne's
mailboxes.

**Fix:** save the original parameter values in `begin` and restore them at the start of each
`process` call, or build a separate settings table per item. Add a two-app pipeline test.

## High

### 3. A changed management scope filter can be treated as unchanged

`src/EXORBACforAppManagement/Private/Test-RBAC4AppRecipientFilterEqual.ps1:10`

The comparison removes all parentheses and whitespace, including inside quoted values. Both of
these pairs compare as equal:

- `((A) -or (B)) -and (C)` and `(A) -or ((B) -and (C))`
- `'Sales (EU)'` and `'SalesEU'`

`Set-RBAC4AppEntry` then leaves the old, possibly wider, filter in place and reports success.
`Test-RBAC4AppEntry` also reports it as valid.

**Fix:** keep quoted values intact and remove only redundant outer parentheses. When the two sides
still differ, treat them as different: an unnecessary update is safer than a missed one.

### 4. Adding an existing member aborts provisioning

`New-RBAC4AppEntry.ps1:509`, `Invoke-RBAC4AppConfig.ps1:393`

`Add-DistributionGroupMember` runs with `-ErrorAction Stop` and no "already a member" check. The
error skips everything after it, including the role assignment. It affects:

- **The default path.** `GraphAPI-Dummy` is added when the group is created and is also the default
  `-Members` value, so it is added twice.
- **Re-runs.** Running again with `u1,u2` when `u1` is already a member adds neither.

The stub raises the error Exchange Online is expected to raise. A
[Microsoft Q&A answer](https://learn.microsoft.com/answers/a/12620655) describes the same failure,
but confirm it in a test tenant. The existing tests mock the cmdlet as always succeeding.

**Fix:** skip members that are already present, as `Set-RBAC4AppEntry.ps1:601` does, and record a
failed member in `Errors` without abandoning the rest.

### 5. The permission audit script uses the wrong Microsoft Graph AppId

`src/utils/compare-RAgrantedVsProtected.ps1:74`

The script has `00000003-0000-0000-c000-000000000001`. Microsoft Graph is
`00000003-0000-0000-c000-000000000000`, as used elsewhere in this repository. No Graph permission
is ever recognised as mailbox-related, so an app with unrestricted `Mail.ReadWrite` is listed as
"N/A" and the script can print "No applications found with unrestricted tenant-wide mailbox
permissions".

**Fix:** correct the id and add a test. The permission list also lacks `Mail.ReadBasic` and
`MailboxSettings.*`. The script checks only Application Access Policies. An app scoped by RBAC
that still holds the Entra permission is correctly shown as high risk, because the two grants add up. Treat earlier reports from this script as unreliable.

### 6. A deleted scope group can resolve to a different group

`src/EXORBACforAppManagement/Private/Resolve-RBAC4AppScope.ps1:94`

When a group is not found, the code runs an ambiguous name search and accepts a single hit even if
its name does not match. That search matches prefixes. With `USRACo1P-MailApp` deleted and
`USRACo1P-MailAppTwo` present, `Get-RBAC4AppEntry` reported the other group's members under the
original name, with `ScopeGroupResolved = True` and no warning. `Export-RBAC4AppConfig` then
exports them without needing `-Force`.

**Fix:** accept only exact name, display name or alias matches.

### 7. Failed or truncated member reads look like complete ones

`Resolve-RBAC4AppScope.ps1:75,81,105,109,113,194`

Member reads use `SilentlyContinue`. A failed read returned zero members, no warning and
`ScopeGroupResolved = True`, and that result feeds exported configs. The reads also omit
`-ResultSize`; [Microsoft documents](https://learn.microsoft.com/exchange/reference/admin-api-endpoints-distribution-group-member#request-model)
a default of 1,000 results for this operation, so larger groups may be exported incomplete.

**Fix:** use `-ErrorAction Stop -ResultSize Unlimited`, turn a failure into a row warning, and make
export refuse it without `-Force`.

### 8. `-FailOnError` is ignored for files holding several configs

`Invoke-RBAC4AppConfig.ps1:123-126`

For an array file, the function calls itself once per entry but does not pass `-FailOnError` on. The
same bad config raised one `RBAC4AppOperationFailed` error as a single file and none as an array. A
CI job would pass although provisioning failed. `Export-RBAC4AppConfig` writes such arrays when
`-Path` is a file.

**Fix:** pass `-FailOnError` through and add an array test.

### 9. Disabled assignments are exported as enabled and validated as healthy

`ConvertTo-RBAC4AppConfigFromEntry.ps1:120-139`, `Test-RBAC4AppEntry.ps1:461-476`

Nothing checks `Enabled` on export, and the config cannot express it. Re-applying an exported config
elsewhere, or after the assignment is removed, grants access that had been switched off.
`Test-RBAC4AppEntry` returned `IsValid = True` for a disabled assignment.

**Fix:** refuse to export disabled assignments without `-Force`, and report them in `Test-` and
`Set-`.

## Medium

### 10. `Remove-RBAC4AppEntry` skips its member check when the group read fails

`Remove-RBAC4AppEntry.ps1:269-275,282`

A failed group lookup is treated as "group does not exist", so the check for real members is
skipped. Reproduced: a group with a real member and a failed read led to the role assignment being
removed and `IsRemoved = True`, with the group still there. The management scope read on line 282
and the legacy group check have the same pattern.

**Fix:** treat only a "not found" error as absent, and abort on any other error.

### 11. Explicit group names with spaces, dots or underscores break

`New-RBAC4AppDistributionGroup.ps1:133`, `New-RBAC4AppUnifiedGroup.ps1:81`

The group functions clean the name, but their callers keep using the original.
`-AccessGroupName 'My Scope_Group'` created `MyScopeGroup`, then failed because `My Scope_Group`
does not exist. If a group with the original name already exists, a second, unused group is created.
Configs exported from groups with such names are affected too.

**Fix:** look up the exact name first, clean it only when creating, and have callers use the
returned `Name`.

### 12. Hand-written YAML is misread without an error

`ConvertFrom-RBAC4AppYaml.ps1:43,116,163`

State files are meant to be written by hand, but the parser supports only the style the module
writes. Reproduced:

| Input | Read as |
| --- | --- |
| `Roles: [Mail.Send]` | No roles |
| `Members: [a@x, b@x]` | Explicitly no members |
| `ScopeFilter: Department -eq 'Sales'` | Closing quote lost, so an invalid filter |
| `SchemaVersion: 4.4 # current` | `4.4 # current`, which is rejected |

Unknown or misspelled keys are also ignored.

**Fix:** support these forms, or fail with the line number. Rejecting unknown keys would catch typos.

### 13. A mistyped role is found only after changes are made

`New-RBAC4AppEntry.ps1:555-561`, `Invoke-RBAC4AppConfig.ps1:464`

With `-Role Mail.Send,Mail.Sned,Mail.Read`, the group, member and first assignment were created, then
the run stopped with "Cannot bind argument to parameter 'ShortRoleName'". `Mail.Read` was never
assigned. `New-RBAC4AppConfig` also writes unknown roles without complaint.

**Fix:** check every role against `Get-AppRoleMap` before making any change.

### 14. `Set-RBAC4AppEntry` deletes an assignment after any update failure

`Set-RBAC4AppEntry.ps1:702-706`

If `Set-ManagementRoleAssignment` fails for any reason, including throttling, the assignment is
deleted and recreated. If the second step fails too, the app loses access. The summary shows only the
creation error and does not say that the old assignment is gone.

**Fix:** use this fallback only for errors that mean the change is unsupported. If recreation fails,
try to restore the original and say so in `Errors`.

### 15. Relative output paths can write to the wrong folder

`New-RBAC4AppConfig.ps1:574-580`, `Write-RBAC4AppConfigFile.ps1:81-83`

.NET file calls use the process folder, not PowerShell's current location. After `Set-Location`,
`New-RBAC4AppConfig -OutputPath .` returned a path that did not exist in the current folder; the
file was elsewhere. `Export-RBAC4AppConfig` shares the pattern, by reading.

**Fix:** use `GetUnresolvedProviderPathFromPSPath`, as `Convert-ApplicationAccessPolicyToRBAC` does.

### 16. A release tag is not checked against the module version

`.github/workflows/release.yml`

Tagging `v0.9.0` today would publish a release named v0.9.0 containing module 0.8.34. The manifest
still says 0.8.34 while the changelog describes 0.9.0.

**Fix:** fail the workflow when the tag and `ModuleVersion` differ.

## Low

### 17. `-WhatIf` reports members as added

`New-RBAC4AppEntry.ps1:515`, `Invoke-RBAC4AppConfig.ps1:399`

`MembersAdded` is filled outside the `ShouldProcess` check, so `-WhatIf` or answering "No" still
lists members as added. `Set-RBAC4AppEntry` does this correctly.

### 18. Smaller issues

- **`src/build.ps1`:** `Invoke-Publish` cannot be reached and uses undefined `$NuGetApiKey` and `$Force`.
- **PowerShell 5.1:** the manifest claims support, but CI runs only PowerShell 7 on Linux, and the
  tests use `Join-Path` syntax that 5.1 lacks. Add a Windows 5.1 import check or require 7.
- **`.github/dependabot.yml`:** `package-ecosystem` is empty, so it does nothing. Use
  `github-actions`.
- **`.github/SECURITY.md`:** still GitHub's template, with versions this project never had and no
  contact for reporting vulnerabilities.
- **Local summaries:** `New-RBAC4AppEntry` and `Invoke-RBAC4AppConfig` leave a `.clixml` with tenant
  and mailbox details in the temp folder on every run. Make this opt-in.
- **Operator filtering:** `New-` and `Set-RBAC4AppEntry` remove the signed-in user from `-Members`;
  `Invoke-RBAC4AppConfig` does not.
- **Granted permissions:** `Convert-ApplicationAccessPolicyToRBAC.ps1:243` and
  `Invoke-MsGraphEntraIDApiPerm.ps1:106` read grants without `-All`, so an app with many grants could
  lose some.
- **Leftovers:** `#REINDENT` markers in `Test-RBAC4AppEntry.ps1:334,381`, and several items in
  `plans/TODO.md` that are done but still open.

## Test gaps

Coverage is high, but the mocks nearly always succeed and most tests use one application. Add:

1. Two applications whose names produce the same generated name.
2. Two applications piped into every function that accepts pipeline input.
3. Cmdlets that fail as Exchange does: member already present, throttled, access denied.
4. `-WhatIf` checks on the returned summary, not only on the calls made.
5. A smoke test in a real test tenant. The open item in `plans/TODO.md` on `RecipientTypeDetails`
   also needs one.

## Suggested order

1. Findings 1, 2 and 5: wrong access and a misleading audit.
2. Findings 3, 4, 8 and 9: silent failures in normal use.
3. Findings 6, 7 and 10 together, since all three are reads that fail open.
4. Findings 11 to 16 before tagging 0.9.0, then the rest.
