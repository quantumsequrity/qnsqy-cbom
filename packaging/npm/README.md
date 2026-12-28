# qnsqy-cbom

**Find out where classical cryptography is being used in your systems, and what to use instead.**

qnsqy-cbom scans a server, the folder of a database, an archive, a container image or program code, and writes a **Cryptography Bill of Materials (CBOM)** in CycloneDX. For each algorithm, certificate, key and protocol setting that it finds, the report says where it is, what it is, why it has to change, and what to use instead, for example ML-KEM, ML-DSA or SLH-DSA.

It is one program. It works fully offline and needs no account, no server and no database. It is open source under Apache-2.0.

## Use it

```sh
npx qnsqy-cbom scan .               # run it once
npm install --global qnsqy-cbom     # or install it
qnsqy-cbom scan /srv/app --output app.cbom.json
```

npm downloads the program once, about 10 MB. A scan itself opens no network connection.

These packages are for **Linux** on 64-bit Intel, AMD and ARM, with any distribution, and need Node.js 18 or newer. On other systems use the container image:

```sh
docker run --rm --network none --read-only -v "$PWD:/scan:ro" ghcr.io/quantumsequrity/qnsqy-cbom scan /scan
```

There are also packages for apt, dnf and Homebrew: [all ways to install it](https://github.com/quantumsequrity/qnsqy-cbom#install).

## Connect an AI agent

A server for AI agents (MCP) is built in. The agent can scan a folder, explain the findings and make a migration plan. It reads only the folder behind `--root`:

```json
{
  "mcpServers": {
    "qnsqy-cbom": {
      "command": "npx",
      "args": ["-y", "qnsqy-cbom", "mcp", "--root", "/srv/app"]
    }
  }
}
```

[How to add it to your agent, and what the agent learns](https://github.com/quantumsequrity/qnsqy-cbom/blob/main/docs/AI-AGENTS.md)

## What is in the packages

The program is the same, byte for byte, as in the signed release on GitHub. This package holds its SHA-256 and compares it before each start. No script runs when npm installs it.

## More

* [Read me](https://github.com/quantumsequrity/qnsqy-cbom#readme), [all it can do](https://github.com/quantumsequrity/qnsqy-cbom/blob/main/docs/FEATURES.md) and [recipes](https://github.com/quantumsequrity/qnsqy-cbom/blob/main/docs/GUIDE.md)
* [Demo on YouTube](https://youtu.be/dsNMxrIkYzo)
* [Report a security problem](https://github.com/quantumsequrity/qnsqy-cbom/blob/main/SECURITY.md)
