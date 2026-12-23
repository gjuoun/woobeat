#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

targets="linux/amd64,linux/arm64,darwin/arm64,darwin/amd64"
version="dev"
commit=""
out_dir="${OUT_DIR:-dist}"

usage() {
  cat <<'USAGE'
usage: scripts/build-release.sh [--targets os/arch,...] [--version v] [--commit sha] [--out-dir dir]

Builds static wooctl binaries for the requested targets and writes SHA256SUMS.
Defaults: targets=linux/amd64,linux/arm64,darwin/arm64,darwin/amd64 version=dev out-dir=dist (or $OUT_DIR)
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --targets)
      if [[ $# -lt 2 ]]; then
        echo "error: --targets requires a value" >&2
        exit 2
      fi
      targets="$2"
      shift 2
      ;;
    --targets=*)
      targets="${1#*=}"
      shift
      ;;
    --version)
      if [[ $# -lt 2 ]]; then
        echo "error: --version requires a value" >&2
        exit 2
      fi
      version="$2"
      shift 2
      ;;
    --version=*)
      version="${1#*=}"
      shift
      ;;
    --commit)
      if [[ $# -lt 2 ]]; then
        echo "error: --commit requires a value" >&2
        exit 2
      fi
      commit="$2"
      shift 2
      ;;
    --commit=*)
      commit="${1#*=}"
      shift
      ;;
    --out-dir)
      if [[ $# -lt 2 ]]; then
        echo "error: --out-dir requires a value" >&2
        exit 2
      fi
      out_dir="$2"
      shift 2
      ;;
    --out-dir=*)
      out_dir="${1#*=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$commit" ]]; then
  if [[ -e .git ]] && command -v git >/dev/null 2>&1; then
    commit="$(git rev-parse --short HEAD 2>/dev/null || true)"
  fi
  if [[ -z "$commit" ]]; then
    commit="unknown"
  fi
fi

if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
  build_date="$(date -u -d "@${SOURCE_DATE_EPOCH}" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "${SOURCE_DATE_EPOCH}" +%Y-%m-%dT%H:%M:%SZ)"
else
  build_date="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
fi

IFS=',' read -r -a target_list <<< "$targets"
mkdir -p "$out_dir"

artifacts=()
darwin_amd64_built=false
darwin_arm64_built=false

for target in "${target_list[@]}"; do
  if [[ -z "$target" ]]; then
    continue
  fi
  if [[ "$target" != */* ]]; then
    echo "error: invalid target (want os/arch): $target" >&2
    exit 2
  fi
  os="${target%%/*}"
  arch="${target#*/}"
  if [[ -z "$os" || -z "$arch" || "$arch" == */* ]]; then
    echo "error: invalid target (want os/arch): $target" >&2
    exit 2
  fi
  name="wooctl-${os}-${arch}"
  out="${out_dir}/${name}"
  echo "building ${os}/${arch} -> ${out}"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -X main.buildVersion=${version} -X main.buildCommit=${commit} -X main.buildDate=${build_date}" \
    -o "$out" ./cmd/wooctl
  artifacts+=("$name")
  if [[ "$target" == "darwin/amd64" ]]; then
    darwin_amd64_built=true
  fi
  if [[ "$target" == "darwin/arm64" ]]; then
    darwin_arm64_built=true
  fi
done

if [[ ${#artifacts[@]} -eq 0 ]]; then
  echo "error: no targets selected" >&2
  exit 2
fi

if [[ "$darwin_amd64_built" == true && "$darwin_arm64_built" == true ]] && command -v lipo >/dev/null 2>&1; then
  universal="${out_dir}/wooctl-darwin-universal"
  lipo -create "${out_dir}/wooctl-darwin-arm64" "${out_dir}/wooctl-darwin-amd64" -output "$universal"
  chmod +x "$universal"
  artifacts+=("wooctl-darwin-universal")
fi

(
  cd "$out_dir"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${artifacts[@]}" > SHA256SUMS
  else
    shasum -a 256 "${artifacts[@]}" > SHA256SUMS
  fi
)

echo "wrote ${out_dir}/SHA256SUMS"
