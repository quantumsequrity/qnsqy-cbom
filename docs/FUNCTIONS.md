# In-house function lists

Run `qnsqy-cbom scan --functions functions.json ./src ./bin`. The list applies to this scan and to the members of archives it reads. Keep it outside the input tree to avoid scanning the list itself.

## Example

```json
{
  "functions": [
    { "name": "team_digest", "algorithm": "SHA-256" },
    { "name": "team.wrap", "algorithm": "AES-256-GCM" },
    { "name": "org.example.Box.sign", "algorithm": "Ed25519" }
  ]
}
```

## Schema

| Location | Required type | Constraints |
| --- | --- | --- |
| Root | JSON object | Its only field is `functions`. The file must be regular and at most 1 MiB. |
| `functions` | Array | 1 to 4,096 objects. Each must have exactly `name` and `algorithm`. |
| `name` | String | One to nine ASCII identifiers joined by dots, at most 128 bytes. Each identifier matches `[A-Za-z_][A-Za-z0-9_]*`. Names are case sensitive and unique. |
| `algorithm` | String | At most 128 bytes, with at least one non-space character and no control characters. Use the algorithm names accepted by the scanner. |

A wrong JSON structure gives the file, line and column. A bad value gives the zero-based array index and field. The scanner refuses duplicate names and collisions with the built-in native function table. It keeps an unknown algorithm as `not identified`. No plug-in is loaded, and strings are never evaluated as regular expressions or commands.

## Reading the result

The list is used in two places:

* **Source code.** The tool looks for written calls, in C, C++, Objective-C, C#, Visual Basic, Java, Kotlin, Scala, Groovy, Go, Rust, Swift, Python, Ruby, Perl, PHP, JavaScript, TypeScript, Dart, Lua, R, Julia, Erlang, Elixir, Ada, Delphi and SQL. Use dots between the names in a qualified call.
* **Compiled programs.** The tool looks for the names in the tables of a program, and for the methods that compiled Java calls. For a program of Linux, write the name as `nm` shows it.

The mapping is your own statement. The result says where the call or the name stands, with the algorithm that you gave for it. Matched names appear in the report, so list only names that you may show.
