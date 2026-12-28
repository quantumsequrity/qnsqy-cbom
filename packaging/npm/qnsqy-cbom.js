#!/usr/bin/env node
'use strict';

// Starts the program qnsqy-cbom that npm has put beside this package.
//
// npm installs one more package, with the program for this system (PROGRAMS).
// Nothing runs while npm installs, and nothing is fetched here. Before each
// start the SHA-256 of the program is compared with the one in checksums.json,
// which is a part of this package: another program is not started.

const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { constants } = require('node:os');
const { dirname, join } = require('node:path');
const { spawn } = require('node:child_process');

const PROGRAMS = {
  'linux-x64': '@quantumsequrity/qnsqy-cbom-linux-x64',
  'linux-arm64': '@quantumsequrity/qnsqy-cbom-linux-arm64',
};

function stop(...lines) {
  process.stderr.write(`qnsqy-cbom: ${lines.join('\n')}\n`);
  process.exit(70);
}

function program() {
  const system = `${process.platform}-${process.arch}`;
  const name = PROGRAMS[system];
  if (!name) {
    stop(
      `the npm package is for Linux on 64-bit Intel, AMD and ARM, not for ${system}.`,
      'With Docker or Podman it runs on this system too:',
      '  docker run --rm --network none --read-only -v "/path/to/folder:/scan:ro" ghcr.io/quantumsequrity/qnsqy-cbom scan /scan',
      'All ways to install it: https://github.com/quantumsequrity/qnsqy-cbom#install'
    );
  }
  let folder;
  try {
    folder = dirname(require.resolve(`${name}/package.json`));
  } catch {
    stop(
      `the package ${name} is missing. npm leaves it out when optional packages are switched off.`,
      'Install it again with: npm install --global qnsqy-cbom --include=optional'
    );
  }
  const path = join(folder, 'qnsqy-cbom');
  let found;
  try {
    found = createHash('sha256').update(readFileSync(path)).digest('hex');
  } catch (error) {
    stop(`the program could not be read: ${error.message}`);
  }
  if (found !== require('./checksums.json')[system]) {
    stop(
      `${path} is not the program of this release, so it was not started.`,
      `Its SHA-256 is ${found}.`,
      'Install qnsqy-cbom again. If this comes back, please write to security@quantumsequrity.com.'
    );
  }
  return path;
}

const child = spawn(program(), process.argv.slice(2), { stdio: 'inherit' });
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.on(signal, () => child.kill(signal));
}
child.on('error', (error) => stop(`the program could not be started: ${error.message}`));
child.on('exit', (code, signal) => {
  process.exit(signal ? 128 + constants.signals[signal] : code);
});
