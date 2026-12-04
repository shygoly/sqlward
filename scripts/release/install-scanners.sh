#!/usr/bin/env bash
# Public release archives, pinned by SHA-256 from the official release assets.
set -euo pipefail
out="${1:?usage: install-scanners.sh DIRECTORY}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fetch() {
  local name="$1" url="$2" expected="$3" kind="$4"
  local file="$tmp/$name"
  curl -fsSL --retry 4 --proto '=https' "$url" -o "$file"
  printf '%s  %s\n' "$expected" "$file" | sha256sum -c -
  if [[ "$kind" == tar ]]; then
    # Extract only the selected executable from the authenticated archive.
    tar -xOzf "$file" "$name" > "$out/$name"
  else
    cp "$file" "$out/$name"
  fi
  chmod 755 "$out/$name"
}
fetch gitleaks https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb tar
fetch trufflehog https://github.com/trufflesecurity/trufflehog/releases/download/v3.100.1/trufflehog_3.100.1_linux_amd64.tar.gz b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69 tar
fetch osv-scanner https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64 fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8 binary
fetch trivy https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-64bit.tar.gz bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf tar
