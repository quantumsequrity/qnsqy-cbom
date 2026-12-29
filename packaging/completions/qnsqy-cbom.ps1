# Completion of qnsqy-cbom for PowerShell.
# Made by scripts/gen-cli-pages.py from the help of the program.
Register-ArgumentCompleter -Native -CommandName qnsqy-cbom -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $commands = [ordered]@{
        'scan' = 'Scan files and folders and report the cryptographic assets found'
        'assess' = 'Judge a CBOM that exists, of this tool or of another, by the rules and policies of a scan'
        'merge' = 'Add the cryptographic assets of a CBOM to an SBOM that exists'
        'diff' = 'Compare two CBOMs: what is new, what is gone, what changed'
        'plan' = 'Turn a CBOM into a plan'
        'validate' = 'Check a CBOM or SBOM against its official schema, offline'
        'rules' = 'List what the tool reads and the rules it applies'
        'doctor' = 'Show what this build can do on this system'
        'mcp' = 'Let an assistant on this computer use the tool'
        'help' = 'Print the help of a command'
    }
    $options = @{
        'scan' = [ordered]@{
            '--running' = 'Also inventory loaded libraries and kernel and CPU capabilities on Linux'
            '-o' = 'Write the result to this file'
            '--output' = 'Write the result to this file'
            '-f' = 'The format of the result'
            '--format' = 'The format of the result'
            '--write' = 'Write one more output, as FORMAT=FILE; may be given several times'
            '--sbom' = 'Add the result to this SBOM (CycloneDX 1.4 to 1.7, or SPDX 2.2 or 2.3, in JSON) and write the ...'
            '--drop-signature' = 'With --sbom: remove the signature of a signed SBOM instead of refusing to add to it'
            '--baseline' = 'Compare with this earlier CBOM and report what is new'
            '--force' = 'Replace output files that exist'
            '--no-recursive' = 'Do not enter sub-folders'
            '--one-file-system' = 'Stay on the file system of each path given'
            '--ignore' = 'Leave out paths that match this pattern'
            '--no-ignore-file' = 'Do not read the file .cbomignore of a scanned folder'
            '--no-archives' = 'Do not look inside archives'
            '--deep' = 'Also search binary files'
            '--no-programs' = 'Do not read compiled programs for the libraries and the functions they can call'
            '--no-code' = 'Do not read program code for the calls of cryptographic functions'
            '--functions' = 'Add exact function-to-algorithm mappings for source and compiled programs'
            '--policy' = 'Judge the result by a policy'
            '--fail-on' = 'Exit with 1 when a finding is at or above this severity'
            '--strict' = 'Exit with 3 when the scan is incomplete'
            '--vulnerabilities' = 'Also write the findings as CycloneDX "vulnerabilities" entries'
            '--timestamp' = 'The time of the scan, RFC 3339'
            '--serial' = 'The serial number of the CBOM (urn:uuid:...)'
            '--max-files' = 'Examine at most this many files of the disk'
            '--max-entries' = 'Keep at most this many different entries, 100000 when nothing is given'
            '--max-file-size' = 'Read files up to this size whole, in bytes'
            '--max-seconds' = 'The most seconds that the scan may take'
            '--target-name' = 'The name of what is scanned, for the document'
            '--target-version' = 'The version of what is scanned, for the document'
            '--target-producer' = 'The organisation that makes what is scanned, for the document, as "Name" or "Name <mail address>"'
            '--author' = 'A person who made the document, as "Name" or "Name <mail address>"; may be given several times'
            '--author-organization' = 'The organisation that made the document, as "Name" or "Name <mail address>"'
            '--key-names' = 'Write the names of keys in saved lists of key services'
            '--no-repository' = 'Do not read the address, the branch and the commit of a git repository that lies at the top of a ...'
            '--sandbox' = 'Restrict the process before the first file is read, where the system can'
            '-q' = 'Print nothing but the result and errors'
            '--quiet' = 'Print nothing but the result and errors'
            '-h' = 'Print help'
            '--help' = 'Print help'
        }
        'assess' = [ordered]@{
            '-o' = 'Write the result to this file'
            '--output' = 'Write the result to this file'
            '-f' = 'The format of the result'
            '--format' = 'The format of the result'
            '--write' = 'Write one more output, as FORMAT=FILE; may be given several times'
            '--force' = 'Replace output files that exist'
            '--policy' = 'Judge the assets by a policy too'
            '--fail-on' = 'Exit with 1 when a finding is at or above this severity'
            '--timestamp' = 'The time of the assessment, RFC 3339'
            '--sandbox' = 'Restrict the process before the document is read, as scan does'
            '-q' = 'Print nothing but the result and errors'
            '--quiet' = 'Print nothing but the result and errors'
            '-h' = 'Print help'
            '--help' = 'Print help'
        }
        'merge' = [ordered]@{
            '--join' = 'Join CBOMs into one, in place of adding to an SBOM'
            '-o' = 'Write the merged SBOM, or with --link the CBOM, to this file'
            '--output' = 'Write the merged SBOM, or with --link the CBOM, to this file'
            '--force' = 'Replace the output file when it exists'
            '--drop-signature' = 'Remove the signature of a signed SBOM instead of refusing to add to it'
            '--link' = 'Leave the SBOM as it is, with its signature, and write the CBOM with a link to it'
            '--timestamp' = 'The time of the merge, RFC 3339'
            '-q' = 'Print nothing but the result and errors'
            '--quiet' = 'Print nothing but the result and errors'
            '-h' = 'Print help'
            '--help' = 'Print help'
        }
        'diff' = [ordered]@{
            '-f' = 'The format of the result'
            '--format' = 'The format of the result'
            '-o' = 'Write the result to this file'
            '--output' = 'Write the result to this file'
            '--force' = 'Replace the output file when it exists'
            '--fail-on' = 'Exit with 1 when a new finding is at or above this severity'
            '-h' = 'Print help'
            '--help' = 'Print help'
        }
        'plan' = [ordered]@{
            '--data-years' = 'How many years data has to stay secret'
            '--migration-years' = 'How many years the migration takes'
            '--horizon' = 'The year from which a quantum computer is to be reckoned with in that scenario'
            '-f' = 'The format of the result'
            '--format' = 'The format of the result'
            '-o' = 'Write the result to this file'
            '--output' = 'Write the result to this file'
            '--force' = 'Replace the output file when it exists'
            '--policy' = 'Plan by a policy too: a built-in name'
            '--timestamp' = 'The time of the plan, RFC 3339'
            '--sandbox' = 'Restrict the process before the document is read, as scan does'
            '-q' = 'Print nothing but the result and errors'
            '--quiet' = 'Print nothing but the result and errors'
            '-h' = 'Print help'
            '--help' = 'Print help'
        }
        'validate' = [ordered]@{
            '--schema' = 'The schema to check against'
            '--empty-fields' = 'Also list which fields of a CycloneDX CBOM are empty that the standard and the guidelines of CERT-In'
            '-h' = 'Print help'
            '--help' = 'Print help'
        }
        'rules' = [ordered]@{
            '--format' = 'The format of the result'
            '-h' = 'Print help'
            '--help' = 'Print help'
        }
        'doctor' = [ordered]@{
            '--format' = 'The format of the result'
            '-h' = 'Print help'
            '--help' = 'Print help'
        }
        'mcp' = [ordered]@{
            '--root' = 'A folder that may be read, with everything below it'
            '--write-to' = 'The one folder in which the assistant may have results written as new files'
            '--max-seconds' = 'The most seconds that one scan may take'
            '--sandbox' = 'Restrict the process'
            '-q' = 'Print no note to standard error'
            '--quiet' = 'Print no note to standard error'
            '-h' = 'Print help'
            '--help' = 'Print help'
        }
    }
    $values = @{
        'scan -f' = @('text', 'cyclonedx', 'cyclonedx-1.6', 'spdx', 'spdx-3.0.1', 'sarif', 'markdown', 'csv', 'html', 'jsonl')
        'scan --format' = @('text', 'cyclonedx', 'cyclonedx-1.6', 'spdx', 'spdx-3.0.1', 'sarif', 'markdown', 'csv', 'html', 'jsonl')
        'scan --write' = @('text=', 'cyclonedx=', 'cyclonedx-1.6=', 'spdx=', 'spdx-3.0.1=', 'sarif=', 'markdown=', 'csv=', 'html=', 'jsonl=')
        'scan --policy' = @('cnsa-2.0', 'cnsa-1.0')
        'scan --fail-on' = @('critical', 'high', 'medium', 'low', 'info')
        'scan --sandbox' = @('auto', 'require', 'off')
        'assess -f' = @('text', 'cyclonedx', 'spdx', 'spdx-3.0.1', 'sarif', 'markdown', 'csv', 'html', 'jsonl')
        'assess --format' = @('text', 'cyclonedx', 'spdx', 'spdx-3.0.1', 'sarif', 'markdown', 'csv', 'html', 'jsonl')
        'assess --write' = @('text=', 'cyclonedx=', 'spdx=', 'spdx-3.0.1=', 'sarif=', 'markdown=', 'csv=', 'html=', 'jsonl=')
        'assess --policy' = @('cnsa-2.0', 'cnsa-1.0')
        'assess --fail-on' = @('critical', 'high', 'medium', 'low', 'info')
        'assess --sandbox' = @('auto', 'require', 'off')
        'diff -f' = @('text', 'json')
        'diff --format' = @('text', 'json')
        'diff --fail-on' = @('critical', 'high', 'medium', 'low', 'info')
        'plan -f' = @('text', 'json', 'csv', 'markdown', 'html')
        'plan --format' = @('text', 'json', 'csv', 'markdown', 'html')
        'plan --policy' = @('cnsa-2.0', 'cnsa-1.0')
        'plan --sandbox' = @('auto', 'require', 'off')
        'validate --schema' = @('cyclonedx-1.4', 'cyclonedx-1.5', 'cyclonedx-1.6', 'cyclonedx-1.7', 'spdx-2.3', 'spdx-3.0.1', 'sarif-2.1.0')
        'rules --format' = @('text', 'json')
        'doctor --format' = @('text', 'json')
        'mcp --sandbox' = @('auto', 'require', 'off')
    }
    $before = @($commandAst.CommandElements | Where-Object {
        $_.Extent.EndOffset -lt $cursorPosition
    } | ForEach-Object { $_.ToString() })
    $command = $before | Select-Object -Skip 1 |
        Where-Object { $commands.Contains($_) } | Select-Object -First 1
    $found = [ordered]@{}
    if (-not $command) {
        $found = $commands
    } elseif ($command -eq 'help') {
        $found = $commands
    } elseif ($values.ContainsKey("$command $($before[-1])")) {
        foreach ($value in $values["$command $($before[-1])"]) { $found[$value] = $value }
    } elseif ($wordToComplete.StartsWith('-')) {
        $found = $options[$command]
    }
    foreach ($name in $found.Keys) {
        if ($name.StartsWith($wordToComplete, [StringComparison]::Ordinal)) {
            [System.Management.Automation.CompletionResult]::new(
                $name, $name, 'ParameterValue', $found[$name])
        }
    }
}
