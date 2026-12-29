# Completion of qnsqy-cbom for bash.
# Made by scripts/gen-cli-pages.py from the help of the program.
_qnsqy_cbom() {
  local cur prev command="" i
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  for ((i = 1; i < COMP_CWORD; i++)); do
    case "${COMP_WORDS[i]}" in
      scan|assess|merge|diff|plan|validate|rules|doctor|mcp|help) command="${COMP_WORDS[i]}"; break ;;
    esac
  done
  case "$command:$prev" in
    scan:-o|scan:--output) return ;;
    scan:-f|scan:--format) mapfile -t COMPREPLY < <(compgen -W "text cyclonedx cyclonedx-1.6 spdx spdx-3.0.1 sarif markdown csv html jsonl" -- "$cur"); return ;;
    scan:--write)
      compopt -o nospace 2>/dev/null
      mapfile -t COMPREPLY < <(compgen -W "text= cyclonedx= cyclonedx-1.6= spdx= spdx-3.0.1= sarif= markdown= csv= html= jsonl=" -- "$cur")
      return ;;
    scan:--sbom) return ;;
    scan:--baseline) return ;;
    scan:--ignore) compopt +o default 2>/dev/null; return ;;
    scan:--functions) return ;;
    scan:--policy) mapfile -t COMPREPLY < <(compgen -W "cnsa-2.0 cnsa-1.0" -- "$cur" ; compgen -f -- "$cur"); return ;;
    scan:--fail-on) mapfile -t COMPREPLY < <(compgen -W "critical high medium low info" -- "$cur"); return ;;
    scan:--timestamp) compopt +o default 2>/dev/null; return ;;
    scan:--serial) compopt +o default 2>/dev/null; return ;;
    scan:--max-files) compopt +o default 2>/dev/null; return ;;
    scan:--max-entries) compopt +o default 2>/dev/null; return ;;
    scan:--max-file-size) compopt +o default 2>/dev/null; return ;;
    scan:--max-seconds) compopt +o default 2>/dev/null; return ;;
    scan:--target-name) compopt +o default 2>/dev/null; return ;;
    scan:--target-version) compopt +o default 2>/dev/null; return ;;
    scan:--target-producer) compopt +o default 2>/dev/null; return ;;
    scan:--author) compopt +o default 2>/dev/null; return ;;
    scan:--author-organization) compopt +o default 2>/dev/null; return ;;
    scan:--sandbox) mapfile -t COMPREPLY < <(compgen -W "auto require off" -- "$cur"); return ;;
    assess:-o|assess:--output) return ;;
    assess:-f|assess:--format) mapfile -t COMPREPLY < <(compgen -W "text cyclonedx spdx spdx-3.0.1 sarif markdown csv html jsonl" -- "$cur"); return ;;
    assess:--write)
      compopt -o nospace 2>/dev/null
      mapfile -t COMPREPLY < <(compgen -W "text= cyclonedx= spdx= spdx-3.0.1= sarif= markdown= csv= html= jsonl=" -- "$cur")
      return ;;
    assess:--policy) mapfile -t COMPREPLY < <(compgen -W "cnsa-2.0 cnsa-1.0" -- "$cur" ; compgen -f -- "$cur"); return ;;
    assess:--fail-on) mapfile -t COMPREPLY < <(compgen -W "critical high medium low info" -- "$cur"); return ;;
    assess:--timestamp) compopt +o default 2>/dev/null; return ;;
    assess:--sandbox) mapfile -t COMPREPLY < <(compgen -W "auto require off" -- "$cur"); return ;;
    merge:-o|merge:--output) return ;;
    merge:--timestamp) compopt +o default 2>/dev/null; return ;;
    diff:-f|diff:--format) mapfile -t COMPREPLY < <(compgen -W "text json" -- "$cur"); return ;;
    diff:-o|diff:--output) return ;;
    diff:--fail-on) mapfile -t COMPREPLY < <(compgen -W "critical high medium low info" -- "$cur"); return ;;
    plan:--data-years) compopt +o default 2>/dev/null; return ;;
    plan:--migration-years) compopt +o default 2>/dev/null; return ;;
    plan:--horizon) compopt +o default 2>/dev/null; return ;;
    plan:-f|plan:--format) mapfile -t COMPREPLY < <(compgen -W "text json csv markdown html" -- "$cur"); return ;;
    plan:-o|plan:--output) return ;;
    plan:--policy) mapfile -t COMPREPLY < <(compgen -W "cnsa-2.0 cnsa-1.0" -- "$cur" ; compgen -f -- "$cur"); return ;;
    plan:--timestamp) compopt +o default 2>/dev/null; return ;;
    plan:--sandbox) mapfile -t COMPREPLY < <(compgen -W "auto require off" -- "$cur"); return ;;
    validate:--schema) mapfile -t COMPREPLY < <(compgen -W "cyclonedx-1.4 cyclonedx-1.5 cyclonedx-1.6 cyclonedx-1.7 spdx-2.3 spdx-3.0.1 sarif-2.1.0" -- "$cur"); return ;;
    rules:--format) mapfile -t COMPREPLY < <(compgen -W "text json" -- "$cur"); return ;;
    doctor:--format) mapfile -t COMPREPLY < <(compgen -W "text json" -- "$cur"); return ;;
    mcp:--root) return ;;
    mcp:--write-to) return ;;
    mcp:--max-seconds) compopt +o default 2>/dev/null; return ;;
    mcp:--sandbox) mapfile -t COMPREPLY < <(compgen -W "auto require off" -- "$cur"); return ;;
  esac
  case "$command:$cur" in
    :*)
      mapfile -t COMPREPLY < <(compgen -W "scan assess merge diff plan validate rules doctor mcp help --help --version" -- "$cur") ;;
    help:*)
      mapfile -t COMPREPLY < <(compgen -W "scan assess merge diff plan validate rules doctor mcp" -- "$cur") ;;
    scan:-*)
      mapfile -t COMPREPLY < <(compgen -W "--running -o --output -f --format --write --sbom --drop-signature --baseline --force --no-recursive --one-file-system --ignore --no-ignore-file --no-archives --deep --no-programs --no-code --functions --policy --fail-on --strict --vulnerabilities --timestamp --serial --max-files --max-entries --max-file-size --max-seconds --target-name --target-version --target-producer --author --author-organization --key-names --no-repository --sandbox -q --quiet -h --help" -- "$cur") ;;
    assess:-*)
      mapfile -t COMPREPLY < <(compgen -W "-o --output -f --format --write --force --policy --fail-on --timestamp --sandbox -q --quiet -h --help" -- "$cur") ;;
    merge:-*)
      mapfile -t COMPREPLY < <(compgen -W "--join -o --output --force --drop-signature --link --timestamp -q --quiet -h --help" -- "$cur") ;;
    diff:-*)
      mapfile -t COMPREPLY < <(compgen -W "-f --format -o --output --force --fail-on -h --help" -- "$cur") ;;
    plan:-*)
      mapfile -t COMPREPLY < <(compgen -W "--data-years --migration-years --horizon -f --format -o --output --force --policy --timestamp --sandbox -q --quiet -h --help" -- "$cur") ;;
    validate:-*)
      mapfile -t COMPREPLY < <(compgen -W "--schema --empty-fields -h --help" -- "$cur") ;;
    rules:-*)
      mapfile -t COMPREPLY < <(compgen -W "--format -h --help" -- "$cur") ;;
    doctor:-*)
      mapfile -t COMPREPLY < <(compgen -W "--format -h --help" -- "$cur") ;;
    mcp:-*)
      mapfile -t COMPREPLY < <(compgen -W "--root --write-to --max-seconds --sandbox -q --quiet -h --help" -- "$cur") ;;
  esac
}
# Where nothing is offered, the shell offers the names of files.
complete -o default -F _qnsqy_cbom qnsqy-cbom
