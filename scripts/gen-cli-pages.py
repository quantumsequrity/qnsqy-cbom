#!/usr/bin/env python3
"""Write the manual page and the completions for the shells.

Everything comes from the help that the program itself prints, so none of it
can name a command or an option that the program does not have. The exit codes
come from src/error.rs.

  scripts/gen-cli-pages.py <program>           write the files in packaging/
  scripts/gen-cli-pages.py --check <program>   compare them, and change nothing

Needs Python 3 and nothing else.
"""

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
NAME = "qnsqy-cbom"
MADE = "Made by scripts/gen-cli-pages.py from the help of the program."

# Values that an option takes, where its help names them. Each has to stand in
# the help, or this script stops.
VALUES = {
    "--fail-on": ["critical", "high", "medium", "low", "info"],
    "--sandbox": ["auto", "require", "off"],
    "--policy": ["cnsa-2.0", "cnsa-1.0"],
}
# What stands for the name of a file or a folder in a help text.
FILES = {"FILE", "FILE.json", "NAME|FILE", "FORMAT=FILE", "PATH", "CBOM", "SBOM", "OLD", "NEW", "MORE", "FOLDER"}

# Short examples for the manual page. Commands and options are compared with
# the help.
EXAMPLES = [
    ("A report of two folders on the terminal:", "scan /etc /srv/app"),
    (
        "The list as a CBOM in CycloneDX, and a report for people:",
        "scan /srv/app --output app.cbom.json --write html=report.html",
    ),
    ("What to change first, how, and what hangs on it:", "plan app.cbom.json"),
    (
        "What is new since the last scan, and an exit code for a pipeline:",
        "scan /srv/app --baseline last.cbom.json --fail-on high",
    ),
    ("Whether every algorithm is on a list of allowed ones:", "scan /srv/app --policy cnsa-2.0"),
    (
        "One file with software and cryptography, from an SBOM that exists:",
        "scan /srv/app --sbom app.sbom.json --output app.with-crypto.json",
    ),
    ("Whether a file meets its official schema:", "validate app.cbom.json"),
]


def stop(text):
    sys.exit(f"gen-cli-pages.py: {text}")


def ask(program, *arguments):
    """What the program prints; it is called by its own name, whatever the file is called."""
    done = subprocess.run(
        [NAME, *arguments], executable=program, capture_output=True, timeout=30, check=False
    )
    if done.returncode != 0:
        stop(f"{' '.join(arguments)} ended with {done.returncode}")
    return done.stdout.decode("utf-8")


class Entry:
    """An option, an argument or a command: its names, its value and its help."""

    def __init__(self, short, long, value, text):
        self.short, self.long, self.value, self.text = short, long, value, text

    @property
    def names(self):
        return [name for name in (self.short, self.long) if name]

    @property
    def several(self):
        return "may be given several times" in self.text


ENTRY = re.compile(
    r"^ {2,6}(?:(-\w), )?(--[a-z0-9-]+|<[^>]+>(?:\.\.\.)?|\[[A-Z.]+\](?:\.\.\.)?|[a-z][a-z-]+)"
    r"(?: (<[^>]+>))?(?: {2,}(.*))?$"
)


def entries(lines):
    found = []
    for line in lines:
        # A line that begins further in belongs to the entry above it.
        match = ENTRY.match(line) if not line.startswith(" " * 10) else None
        if match:
            short, long, value, text = match.groups()
            found.append(Entry(short, long, value.strip("<>") if value else None, text or ""))
        elif line.strip():
            if not found:
                stop(f"a line of the help was not understood: {line!r}")
            found[-1].text = f"{found[-1].text} {line.strip()}".strip()
    return found


class Page:
    """The help of the program or of one command."""

    def __init__(self, text):
        about, _, rest = text.partition("Usage: ")
        self.about = [part.strip() for part in about.strip().split("\n\n") if part.strip()]
        usage, _, rest = rest.partition("\n")
        self.usage = usage.strip()
        self.parts = {}
        heading = None
        for line in rest.split("\n"):
            if re.fullmatch(r"[A-Z][a-z]+:", line):
                heading = line[:-1]
                self.parts[heading] = []
            elif heading:
                self.parts[heading].append(line)
            elif line.strip():
                stop(f"a line of the help was not understood: {line!r}")
        self.parts = {heading: entries(lines) for heading, lines in self.parts.items()}

    def options(self):
        return self.parts.get("Options", [])

    def arguments(self):
        return self.parts.get("Arguments", [])


def values(option):
    """The words that an option takes, or None when it takes anything."""
    if option.long in ("--format", "--write"):
        formats = values_of_format(option)
        return formats or None
    if option.long == "--schema":
        found = []
        for word in re.findall(r"\b(?:cyclonedx|spdx|sarif)-[0-9.]*[0-9]", option.text):
            if found and f"{found[-1]} to {word}" in option.text:
                stem, low = found[-1].rsplit(".", 1)
                found.extend(f"{stem}.{n}" for n in range(int(low) + 1, int(word.rsplit(".", 1)[1])))
            found.append(word)
        return found
    known = VALUES.get(option.long)
    if known:
        for word in known:
            if word not in option.text:
                stop(f"{option.long} does not name {word} any more")
    return known


def values_of_format(option):
    match = re.search(r"The format of the result: (.*?)\. ", option.text + " ")
    if not match:
        return []
    listed = re.sub(r"\([^)]*\)", "", match.group(1))
    words = [word.strip() for word in re.split(r",| or ", listed)]
    for word in words:
        if not re.fullmatch(r"[a-z0-9.-]+", word):
            stop(f"a format was not understood: {word!r}")
    return words


def takes_files(option):
    return option.value in FILES


def short_text(text):
    """The first part of a help text, for a list that a shell shows."""
    text = text.replace("`", "")
    text = re.split(r"(?<=[a-z0-9)])(?:[.;] | \()", text, maxsplit=1)[0].rstrip(".")
    before, colon, _ = text.partition(": ")
    if colon and len(before) > 20:
        text = before
    if len(text) > 100:
        text = text[:100].rsplit(" ", 1)[0].rstrip(",") + " ..."
    return text


def exit_codes():
    source = (ROOT / "src/error.rs").read_text(encoding="utf-8")
    part = source.partition("pub mod exit {")[2].partition("\n}\n")[0]
    found = []
    text = []
    for line in part.split("\n"):
        line = line.strip()
        if line.startswith("/// "):
            text.append(line[4:])
        match = re.match(r"pub const \w+: u8 = (\d+);", line)
        if match:
            found.append((match.group(1), " ".join(text)))
            text = []
    if len(found) < 5:
        stop("the exit codes were not found in src/error.rs")
    return found


# ---- the manual page


def roff(text):
    text = text.replace("\\", "\\e").replace("-", "\\-").replace("'", "\\(aq")
    text = re.sub(r"`([^`]*)`", r"\\fB\1\\fR", text)
    return "\\&" + text if text.startswith((".", "\\(aq")) else text


def roff_names(entry):
    names = ", ".join(f"\\fB{roff(name)}\\fR" for name in entry.names)
    return names + (f" \\fI{roff(entry.value)}\\fR" if entry.value else "")


def manual(top, commands, version):
    out = [
        f'.\\" {MADE}',
        f'.TH QNSQY\\-CBOM 1 "" "{roff(NAME)} {roff(version)}" "User Commands"',
        ".SH NAME",
        f"{roff(NAME)} \\- list the cryptography in files, programs and settings (CBOM)",
        ".SH SYNOPSIS",
    ]
    for name, page in commands.items():
        words = page.usage.split(" ")[2:]
        out += [".PP", f".B {roff(NAME)} {roff(name)}", roff(" ".join(words)) or "\\&"]
    out.append(".SH DESCRIPTION")
    for index, part in enumerate(top.about):
        if index:
            out.append(".PP")
        out.append(roff(part))
    out.append(".SH COMMANDS")
    for name, page in commands.items():
        out += [f'.SS "{roff(name)}"', roff(" ".join(page.about)) + "."]
        for entry in page.arguments():
            out += [".TP", f"\\fI{roff(entry.long)}\\fR", roff(entry.text)]
        for entry in page.options():
            if entry.long != "--help":
                out += [".TP", roff_names(entry), roff(entry.text)]
    out += [
        ".SH OPTIONS",
        ".TP",
        "\\fB\\-h\\fR, \\fB\\-\\-help\\fR",
        "Print the help, of the program or of a command.",
        ".TP",
        "\\fB\\-V\\fR, \\fB\\-\\-version\\fR",
        "Print the version.",
        ".SH EXIT STATUS",
    ]
    for code, text in exit_codes():
        out += [".TP", f"\\fB{code}\\fR", roff(text) + "."]
    out += [
        ".SH ENVIRONMENT",
        ".TP",
        "\\fBSOURCE_DATE_EPOCH\\fR",
        "The time of the scan in seconds since 1970, where \\-\\-timestamp is not given. With a "
        "fixed time the same files give the same output.",
        ".SH FILES",
        ".TP",
        "\\fI.cbomignore\\fR",
        "Patterns of paths to leave out, in a folder that is scanned; \\-\\-no\\-ignore\\-file "
        "passes them over.",
        ".SH EXAMPLES",
    ]
    for text, line in EXAMPLES:
        out += [".PP", roff(text), ".PP", ".RS 4", ".nf", roff(f"{NAME} {line}"), ".fi", ".RE"]
    out += [
        ".SH SEE ALSO",
        "README.md, FEATURES.md and GUIDE.md beside this program, in the folder of its documents.",
    ]
    return "\n".join(out) + "\n"


# ---- the completions


def bash(top, commands):
    names = " ".join([*commands, "help"])
    out = [
        f"# Completion of {NAME} for bash.",
        f"# {MADE}",
        "_qnsqy_cbom() {",
        '  local cur prev command="" i',
        "  COMPREPLY=()",
        '  cur="${COMP_WORDS[COMP_CWORD]}"',
        '  prev="${COMP_WORDS[COMP_CWORD-1]}"',
        "  for ((i = 1; i < COMP_CWORD; i++)); do",
        '    case "${COMP_WORDS[i]}" in',
        f"      {names.replace(' ', '|')}) command=\"${{COMP_WORDS[i]}}\"; break ;;",
        "    esac",
        "  done",
        '  case "$command:$prev" in',
    ]
    for name, page in commands.items():
        for option in page.options():
            if not option.value:
                continue
            words = values(option)
            case = "|".join(f"{name}:{one}" for one in option.names)
            if option.long == "--write":
                formats = " ".join(f"{word}=" for word in values_of_format(format_of(page)))
                out.append(f"    {case})")
                out.append("      compopt -o nospace 2>/dev/null")
                out.append(f'      mapfile -t COMPREPLY < <(compgen -W "{formats}" -- "$cur")')
                out.append("      return ;;")
            elif words:
                files = ' ; compgen -f -- "$cur"' if takes_files(option) else ""
                out.append(
                    f'    {case}) mapfile -t COMPREPLY < <(compgen -W "{" ".join(words)}" -- '
                    f'"$cur"{files}); return ;;'
                )
            elif takes_files(option):
                out.append(f"    {case}) return ;;")
            else:
                # A name, a number or a time: nothing to offer, no files either.
                out.append(f"    {case}) compopt +o default 2>/dev/null; return ;;")
    out += [
        "  esac",
        '  case "$command:$cur" in',
        "    :*)",
        f'      mapfile -t COMPREPLY < <(compgen -W "{names} --help --version" -- "$cur") ;;',
        "    help:*)",
        f'      mapfile -t COMPREPLY < <(compgen -W "{" ".join(commands)}" -- "$cur") ;;',
    ]
    for name, page in commands.items():
        words = " ".join(one for option in page.options() for one in option.names)
        out.append(f"    {name}:-*)")
        out.append(f'      mapfile -t COMPREPLY < <(compgen -W "{words}" -- "$cur") ;;')
    out += [
        "  esac",
        "}",
        "# Where nothing is offered, the shell offers the names of files.",
        f"complete -o default -F _qnsqy_cbom {NAME}",
    ]
    return "\n".join(out) + "\n"


def format_of(page):
    for option in page.options():
        if option.long == "--format":
            return option
    stop("a command has --write and no --format")


def zsh_text(text):
    return re.sub(r"([\\\[\]:'])", lambda m: "'\\''" if m.group(1) == "'" else "\\" + m.group(1), text)


def zsh(top, commands):
    first = [f"#compdef {NAME}", f"# Completion of {NAME} for zsh.", f"# {MADE}"]
    helpers = []
    out = [
        "_qnsqy-cbom() {",
        "  local context state state_descr line",
        "  typeset -A opt_args",
        "  _arguments -C \\",
        "    '(- *)'{-h,--help}'[Print help]' \\",
        "    '(- *)'{-V,--version}'[Print version]' \\",
        "    '1: :->command' \\",
        "    '*:: :->arguments' && return",
        '  case "$state" in',
        "    command)",
        "      local -a commands",
        "      commands=(",
    ]
    for name, page in commands.items():
        out.append(f"        '{name}:{zsh_text(short_text(' '.join(page.about)))}'")
    out += [
        "        'help:Print the help of a command'",
        "      )",
        "      _describe -t commands command commands ;;",
        "    arguments)",
        '      case "${words[1]}" in',
    ]
    for name, page in commands.items():
        out.append(f"        {name})")
        out.append("          _arguments \\")
        for option in page.options():
            text = f"[{zsh_text(short_text(option.text))}]"
            action = ""
            if option.value:
                words = values(option)
                if option.long == "--write":
                    formats = " ".join(f"{word}=" for word in values_of_format(format_of(page)))
                    helper = f"_{NAME}_{name}_outputs"
                    helpers += [
                        f"{helper}() {{",
                        "  if [[ $PREFIX == *=* ]]; then",
                        "    compset -P '*='",
                        "    _files",
                        "  else",
                        f"    compadd -S '' -- {formats}",
                        "  fi",
                        "}",
                    ]
                    action = f":{zsh_text(option.value)}:{helper}"
                elif words and takes_files(option):
                    helper = f"_{NAME}_{name}{option.long.replace('--', '_')}"
                    helpers += [
                        f"{helper}() {{",
                        f"  _alternative 'names:name:({' '.join(words)})' 'files:file:_files'",
                        "}",
                    ]
                    action = f":{zsh_text(option.value)}:{helper}"
                elif words:
                    action = f":{zsh_text(option.value)}:({' '.join(words)})"
                elif takes_files(option):
                    action = f":{zsh_text(option.value)}:_files"
                else:
                    action = f":{zsh_text(option.value)}: "
            others = " ".join(option.names)
            before = "'*'" if option.several else f"'({others})'"
            names = "{" + ",".join(option.names) + "}" if len(option.names) > 1 else option.long
            out.append(f"            {before}{names}'{text}{action}' \\")
        out.append("            '*:file:_files' ;;")
    out += [
        "        help)",
        f"          _arguments '1:command:({' '.join(commands)})' ;;",
        "      esac ;;",
        "  esac",
        "}",
        'if [ "${funcstack[1]}" = "_qnsqy-cbom" ]; then',
        '  _qnsqy-cbom "$@"',
        "else",
        f"  compdef _qnsqy-cbom {NAME}",
        "fi",
    ]
    return "\n".join(first + helpers + out) + "\n"


def fish_text(text):
    return text.replace("\\", "\\\\").replace("'", "\\'")


def fish(top, commands):
    out = [f"# Completion of {NAME} for fish.", f"# {MADE}"]
    start = f"complete -c {NAME}"
    none = f"-n 'not __fish_seen_subcommand_from {' '.join([*commands, 'help'])}'"
    for name, page in commands.items():
        text = fish_text(short_text(" ".join(page.about)))
        out.append(f"{start} -f {none} -a {name} -d '{text}'")
    out.append(f"{start} -f {none} -a help -d 'Print the help of a command'")
    out.append(f"{start} -f {none} -s h -l help -d 'Print help'")
    out.append(f"{start} -f {none} -s V -l version -d 'Print version'")
    out.append(f"{start} -f -n '__fish_seen_subcommand_from help' -a '{' '.join(commands)}'")
    for name, page in commands.items():
        where = f"-n '__fish_seen_subcommand_from {name}; and not __fish_seen_subcommand_from help'"
        for option in page.options():
            line = f"{start} {where}"
            if option.short:
                line += f" -s {option.short[1:]}"
            line += f" -l {option.long[2:]}"
            if option.value:
                words = values(option)
                if option.long == "--write":
                    words = [f"{word}=" for word in values_of_format(format_of(page))]
                line += " -r" if takes_files(option) else " -x"
                if words:
                    line += f" -a '{' '.join(words)}'"
            out.append(f"{line} -d '{fish_text(short_text(option.text))}'")
    return "\n".join(out) + "\n"


def shell_text(text):
    return "'" + text.replace("'", "''") + "'"


def powershell(top, commands):
    out = [
        f"# Completion of {NAME} for PowerShell.",
        f"# {MADE}",
        f"Register-ArgumentCompleter -Native -CommandName {NAME} -ScriptBlock {{",
        "    param($wordToComplete, $commandAst, $cursorPosition)",
        "    $commands = [ordered]@{",
    ]
    for name, page in commands.items():
        out.append(f"        {shell_text(name)} = {shell_text(short_text(' '.join(page.about)))}")
    out += [
        "        'help' = 'Print the help of a command'",
        "    }",
        "    $options = @{",
    ]
    for name, page in commands.items():
        out.append(f"        {shell_text(name)} = [ordered]@{{")
        for option in page.options():
            for one in option.names:
                out.append(f"            {shell_text(one)} = {shell_text(short_text(option.text))}")
        out.append("        }")
    out += ["    }", "    $values = @{"]
    for name, page in commands.items():
        for option in page.options():
            words = values(option) if option.value else None
            if option.long == "--write":
                words = [f"{word}=" for word in values_of_format(format_of(page))]
            if words:
                listed = ", ".join(shell_text(word) for word in words)
                for one in option.names:
                    out.append(f"        {shell_text(f'{name} {one}')} = @({listed})")
    out += [
        "    }",
        "    $before = @($commandAst.CommandElements | Where-Object {",
        "        $_.Extent.EndOffset -lt $cursorPosition",
        "    } | ForEach-Object { $_.ToString() })",
        "    $command = $before | Select-Object -Skip 1 |",
        "        Where-Object { $commands.Contains($_) } | Select-Object -First 1",
        "    $found = [ordered]@{}",
        "    if (-not $command) {",
        "        $found = $commands",
        "    } elseif ($command -eq 'help') {",
        "        $found = $commands",
        '    } elseif ($values.ContainsKey("$command $($before[-1])")) {',
        '        foreach ($value in $values["$command $($before[-1])"]) { $found[$value] = $value }',
        "    } elseif ($wordToComplete.StartsWith('-')) {",
        "        $found = $options[$command]",
        "    }",
        "    foreach ($name in $found.Keys) {",
        "        if ($name.StartsWith($wordToComplete, [StringComparison]::Ordinal)) {",
        "            [System.Management.Automation.CompletionResult]::new(",
        "                $name, $name, 'ParameterValue', $found[$name])",
        "        }",
        "    }",
        "}",
    ]
    return "\n".join(out) + "\n"


def main():
    arguments = sys.argv[1:]
    check = arguments[:1] == ["--check"]
    if check:
        arguments = arguments[1:]
    if len(arguments) != 1 or not pathlib.Path(arguments[0]).is_file():
        stop("usage: gen-cli-pages.py [--check] <program>")
    program = str(pathlib.Path(arguments[0]).resolve())
    version = ask(program, "--version").split()[1]
    top = Page(ask(program, "--help"))
    names = [entry.long for entry in top.parts["Commands"] if entry.long != "help"]
    commands = {name: Page(ask(program, name, "--help")) for name in names}
    for name, page in commands.items():
        if not page.usage.startswith(f"{NAME} {name}") or not page.about:
            stop(f"the help of {name} was not understood")
    for _, line in EXAMPLES:
        words = line.split()
        known = {one for option in commands[words[0]].options() for one in option.names}
        for word in words:
            if word.startswith("-") and word not in known:
                stop(f"an example uses {word}, which {words[0]} does not have")
    pages = {
        "qnsqy-cbom.1": manual(top, commands, version),
        "completions/qnsqy-cbom.bash": bash(top, commands),
        "completions/_qnsqy-cbom": zsh(top, commands),
        "completions/qnsqy-cbom.fish": fish(top, commands),
        "completions/qnsqy-cbom.ps1": powershell(top, commands),
    }
    old = []
    for name, text in pages.items():
        path = ROOT / "packaging" / name
        if check:
            if not path.is_file() or path.read_text(encoding="utf-8") != text:
                old.append(f"packaging/{name}")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
    if old:
        stop(f"not as the program says: {', '.join(old)}. Run scripts/gen-cli-pages.py <program>")
    options = sum(len(page.options()) for page in commands.values())
    done = "agree with the program" if check else "written"
    print(f"manual page and completions {done}: {len(commands)} commands, {options} options")


if __name__ == "__main__":
    main()
