#!/usr/bin/env bash
# update-schemas.sh: download the official JSON schemas this tool validates
# against, into schemas/, and write schemas/MANIFEST.sha256.
#
# Run it by hand when a schema is to be refreshed, then review the diff of
# MANIFEST.sha256 and of the schema files before committing. The tool itself
# never downloads anything: it validates against the files vendored here.
#
# Usage: scripts/update-schemas.sh
set -euo pipefail

root="$(dirname "$(dirname "$(readlink -f "$0")")")"
out="$root/schemas"
mkdir -p "$out"

fetch() {
  # fetch <file name> <url>
  local name="$1" url="$2" tmp
  tmp="$(mktemp "$out/.dl.XXXXXX")"
  if ! curl --fail --silent --show-error --location --max-time 60 --output "$tmp" "$url"; then
    rm -f "$tmp"
    echo "FAILED  $name  $url" >&2
    return 1
  fi
  mv -f "$tmp" "$out/$name"
  chmod 0644 "$out/$name"
  printf 'ok      %-40s %8s bytes\n' "$name" "$(stat -c %s "$out/$name")"
}

# CycloneDX. The BOM schemas come from the 1.7 release tag. The licence list
# and the cryptography registry are living files: the copy served at
# cyclonedx.org is the one a schema's "$id" points to, and it has changed since
# the tag (the tag lists 77 algorithm families, the site 93). Both registry
# copies are kept: the writer emits only values that both accept, and the
# validator accepts values that either accepts. The BOM schema of 1.7 at the
# site has newer words in six descriptions and comments than the one of the
# tag, and the same rules (compared on 30 November 2026).
cdx="https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema"
live="https://cyclonedx.org/schema"
fetch bom-1.7.schema.json "$cdx/bom-1.7.schema.json"
fetch bom-1.6.schema.json "$cdx/bom-1.6.schema.json"
fetch bom-1.5.schema.json "$cdx/bom-1.5.schema.json"
fetch bom-1.4.schema.json "$cdx/bom-1.4.schema.json"
fetch jsf-0.82.schema.json "$cdx/jsf-0.82.schema.json"
fetch spdx.schema.json "$live/spdx.schema.json"
fetch cryptography-defs.schema.json "$live/cryptography-defs.schema.json"
fetch cryptography-defs.json "$live/cryptography-defs.json"
fetch cryptography-defs.tag-1.7.schema.json "$cdx/cryptography-defs.schema.json"
fetch spdx-2.3.schema.json "https://raw.githubusercontent.com/spdx/spdx-spec/v2.3/schemas/spdx-schema.json"
fetch spdx-3.0.1.schema.json "https://spdx.org/schema/3.0.1/spdx-json-schema.json"
fetch sarif-2.1.0.schema.json "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"

(
  cd "$out"
  LC_ALL=C sha256sum -- *.json > MANIFEST.sha256
)
echo "wrote $out/MANIFEST.sha256"
