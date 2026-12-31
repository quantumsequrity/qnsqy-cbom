# In a pipeline

A pipeline can write the CBOM of every version of your software, show the findings where you look at other findings, and stop when something weak is added.

On GitHub it takes one line, after the step that checks out your code:

```yaml
- uses: quantumsequrity/qnsqy-cbom@v1
```

The report stands on the page of the run, and the CBOM (`cbom.cdx.json`) and the findings as SARIF (`cbom.sarif`) lie in the folder of your code for the next step. [Below](#github) is a whole workflow.

One script does the work everywhere: [`scripts/pipeline.sh`](../scripts/pipeline.sh). It takes one fixed version of the program, checks it before anything of it runs, and scans. The scan itself opens no network connection. It checks in one of two ways:

* **By the signature of the release.** The action does this by itself, and so does the script in a copy of this repository: the list of sums of the release has to be signed by our key ([`SIGNING-KEY.asc`](../SIGNING-KEY.asc) beside it), and the archive for your system has to be on that list. It needs `gpg`, which the machines of GitHub have.
* **By a sum that you state,** as in the examples for GitLab, Jenkins and a plain shell. They hold the values of version 1.2.0 and work as they stand: copy, and go. For another version you need two values from [its release](https://github.com/quantumsequrity/qnsqy-cbom/releases): the address of the archive `qnsqy-cbom-VERSION-linux-x86_64.tar.gz`, and its line in `SHA256SUMS`. Check the signature of that list once, by hand, and write both values into your pipeline. A new version is then a change that somebody has looked at. The archive can also lie in a store of your own: every example works with that address, and with a path.

## Start with the state of today

A program that has grown for years has findings, and a pipeline that is red from the first day helps nobody. Write down the state of today once, and let the pipeline speak only of what is new:

<!-- not run: it writes into the repository of your project -->
```sh
qnsqy-cbom scan . --output cbom.baseline.json
git add cbom.baseline.json
```

With `--baseline cbom.baseline.json --fail-on high` the scan ends with 1 only for a **new** finding of that severity: one about an algorithm, a key or a setting that the baseline does not have. At high that is, for example, a server that offers X25519 without a hybrid, or a new key on P-256 or Ed25519. `--fail-on medium` also stops at a new key with RSA or on P-384, and at a server that offers a classical key exchange beside a hybrid. A further place of a known algorithm is shown as changed and does not stop the pipeline. Write the file again when you have repaired something, or when you accept a finding: the change in the repository shows who did it, and when.

A baseline of an older version stays good. When NIST has changed its dates since, the scan judges the baseline by the new ones first, so the change does not count as a new finding. What a later version of the program recognises for the first time does.

| Exit code | What the pipeline does |
|---|---|
| 0 | goes on |
| 1 | stops: there is a finding at or above `--fail-on` |
| 2 | stops: the call is wrong |
| 3 | stops: `--strict` was given, and the scan left something out |
| 5 | stops: a file could not be read or written, or the archive is not the one with the stated sum |

## GitHub

Save this as `.github/workflows/cryptography.yml`. It works on the machines for Linux, macOS and Windows.

```yaml
name: cryptography
on: [push, pull_request]

permissions:
  contents: read
  security-events: write # for the page "Code scanning"

jobs:
  cbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - id: cbom
        uses: quantumsequrity/qnsqy-cbom@v1
        with:
          baseline: cbom.baseline.json
          fail-on: high
      - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        if: always()
        with:
          sarif_file: ${{ steps.cbom.outputs.sarif }}
          category: qnsqy-cbom
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        if: always()
        with:
          name: cbom
          path: ${{ steps.cbom.outputs.cbom }}
```

* **`@v1`** is the newest version 1.x. To let nobody put other code in its place, write the full commit of a version instead. It stands on the page of [each release](https://github.com/quantumsequrity/qnsqy-cbom/releases), and the action then takes the program of exactly that version.
* **The first run** has no `cbom.baseline.json` yet: make it as shown above, or leave the line out.
* **The report on the page of the run** can be seen by everybody who can see the run. `summary: false` leaves it out.
* **The page "Code scanning"** exists for public repositories, and for private ones with GitHub Code Security. Without it, leave out the step with SARIF and the line `security-events`.
* **An archive of your own choice:** `archive` and `sha256` name it, for a machine that reaches only a store of yours.

All inputs of the action stand in [`action.yml`](../action.yml).

### With each release

The users of your software can have its CBOM too. Save this as `.github/workflows/release-cbom.yml`, and the file is added to every release that you publish:

```yaml
name: cbom of a release
on:
  release:
    types: [published]

permissions: {}

jobs:
  cbom:
    runs-on: ubuntu-latest
    permissions:
      contents: write # to add the file to the release
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - id: cbom
        uses: quantumsequrity/qnsqy-cbom@v1
      - run: gh release upload "$TAG" "$CBOM"
        env:
          GH_TOKEN: ${{ github.token }}
          TAG: ${{ github.event.release.tag_name }}
          CBOM: ${{ steps.cbom.outputs.cbom }}
```

A badge in your README then leads to the newest one. Put the names of your project into the address:

```markdown
[![CBOM: CycloneDX](https://img.shields.io/badge/CBOM-CycloneDX-ff6b00)](https://github.com/OWNER/PROJECT/releases/latest/download/cbom.cdx.json)
```

## GitLab

Copy [`packaging/gitlab-ci.yml`](../packaging/gitlab-ci.yml) into the `.gitlab-ci.yml` of your project, and `scripts/pipeline.sh` into its folder `scripts`. `CBOM_ARCHIVE` and `CBOM_SHA256` name version 1.2.0 there. The CBOM, the findings as SARIF and a report for people are kept with the job.

GitLab shows the findings in its own pages when the job ends without an error. So `CBOM_FAIL_ON` stands empty in the template. A second job with `CBOM_FAIL_ON: high` can stop the pipeline.

## Jenkins

```groovy
pipeline {
  agent { label 'linux' }
  environment {
    CBOM_ARCHIVE = 'https://github.com/quantumsequrity/qnsqy-cbom/releases/download/v1.2.0/qnsqy-cbom-1.2.0-linux-x86_64.tar.gz'
    CBOM_SHA256 = '307f3950d947d11b5547bb4abc7be6e6a8366344c933adf94c7daf3fb3ee8410'
    CBOM_OUTPUT = 'cbom.cdx.json'
    CBOM_HTML = 'cbom.html'
    CBOM_BASELINE = 'cbom.baseline.json'
    CBOM_FAIL_ON = 'high'
  }
  stages {
    stage('Cryptography') {
      steps { sh 'bash scripts/pipeline.sh' }
    }
  }
  post {
    always { archiveArtifacts artifacts: 'cbom.cdx.json, cbom.html', allowEmptyArchive: true }
  }
}
```

## Any other system, or a plain shell

<!-- not run: it fetches the archive of a release -->
```sh
CBOM_ARCHIVE=https://github.com/quantumsequrity/qnsqy-cbom/releases/download/v1.2.0/qnsqy-cbom-1.2.0-linux-x86_64.tar.gz \
CBOM_SHA256=307f3950d947d11b5547bb4abc7be6e6a8366344c933adf94c7daf3fb3ee8410 \
CBOM_PATHS=src \
CBOM_FAIL_ON=high \
bash scripts/pipeline.sh
```

With a program that is there already, `CBOM_PROGRAM=/usr/bin/qnsqy-cbom` takes the place of the first two lines. The top of the script lists every variable.

## Images of containers

Scan the image that you ship, not only the source: it holds the libraries of the system too.

<!-- not run: it needs a container of your own -->
```sh
podman save -o app.tar app:latest # or docker save
qnsqy-cbom scan app.tar --output app.cbom.json
```

## Things to know

* The time of the scan stands in the CBOM. With `SOURCE_DATE_EPOCH`, or `--timestamp`, the same files give the same file.
* The files that the script writes are replaced on the next run (`--force`). Name places that nothing else uses.
* `--strict` (`CBOM_STRICT=1`) ends with 3 when something was left out, for example a file that could not be read or a limit that was reached. [FEATURES.md](FEATURES.md#when-a-scan-is-not-complete) says what counts. Turn it on when you have looked at what it names.
* In a call that you write yourself, `--max-seconds 600` ends the scan after ten minutes with what it found until then. Give `--strict` with it, so that a result that is not whole stops the pipeline.
* A CBOM names paths, libraries and weak places. Treat it like the source of the program.
