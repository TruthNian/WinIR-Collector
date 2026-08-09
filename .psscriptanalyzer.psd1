@{
    Severity = @('Error', 'Warning')

    # These rules are intentionally excluded for the legacy single-file entry
    # point. Write-Host is the operator console, internal helper names describe
    # collections, ShouldProcess is not appropriate for private acquisition
    # primitives, and the remaining two rules produce false positives across
    # the top-level script and nested streaming scriptblocks.
    ExcludeRules = @(
        'PSAvoidUsingWriteHost',
        'PSUseSingularNouns',
        'PSUseDeclaredVarsMoreThanAssignments',
        'PSReviewUnusedParameter',
        'PSUseShouldProcessForStateChangingFunctions'
    )
}
