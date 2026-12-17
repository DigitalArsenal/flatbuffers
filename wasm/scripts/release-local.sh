#!/usr/bin/env bash
# Release flatc-wasm from this machine: run the tagged publish workflow under act,
# then publish exactly the package that run built and tested.
#
#   wasm/scripts/release-local.sh wasm-v26.2.2            build, test, publish
#   wasm/scripts/release-local.sh --dry-run <tag|branch>  stop before npm
#
# Needs Docker, act and an npm maintainer login. npm opens the browser once to
# approve the publish. The ref must already be on GitHub.
set -euo pipefail

DRY=
if [ "${1:-}" = --dry-run ]; then DRY=1; shift; fi
REF=${1:?usage: release-local.sh [--dry-run] <tag>}
REPO=${FLATC_RELEASE_REPO:-https://github.com/DigitalArsenal/flatbuffers.git}
IMAGE=flatc-wasm-release:ubuntu-24.04
# Compiler diagnostics put the build path into the shipped JavaScript, so it is fixed and neutral.
WORK=/private/tmp/flatc-wasm-release
[ -d /private/tmp ] || WORK=/tmp/flatc-wasm-release

if [ -z "$DRY" ]; then
  [[ "$REF" == wasm-v* ]] || { echo "A release needs a wasm-v* tag, not $REF" >&2; exit 1; }
  npm whoami >/dev/null 2>&1 || npm login
fi
mkdir "$WORK" || { echo "$WORK exists: another release is running, or an old one can be deleted" >&2; exit 1; }
PACKAGE=
finish() {
  if [ -n "$PACKAGE" ] && [ -s "$PACKAGE" ]; then return; fi
  rm -rf "$WORK"
}
trap finish EXIT
mkdir "$WORK/release" "$WORK/home"
# act asks for a default image when it finds no settings file.
mkdir -p "$WORK/home/config/act" && touch "$WORK/home/config/act/actrc"
git clone --quiet --depth 1 --branch "$REF" "$REPO" "$WORK/flatbuffers"
cd "$WORK/flatbuffers"
COMMIT=$(git rev-parse HEAD)
VERSION=$(node -p "require('./wasm/package.json').version")
grep -q 'Pack for the local release' .github/workflows/npm-publish-wasm.yml ||
  { echo "$REF predates the local release step" >&2; exit 1; }
if [ -z "$DRY" ]; then
  [ "$REF" = "wasm-v$VERSION" ] || { echo "$REF holds version $VERSION" >&2; exit 1; }
  if npm view "flatc-wasm@$VERSION" version >/dev/null 2>&1; then
    echo "flatc-wasm@$VERSION is already on npm" >&2; exit 1
  fi
fi

echo "== $REF $COMMIT: flatc-wasm $VERSION"
docker build --quiet --platform linux/amd64 --tag "$IMAGE" - <<'DOCKERFILE'
FROM catthehacker/ubuntu:act-24.04
RUN apt-get update && apt-get install -y --no-install-recommends cmake ninja-build && rm -rf /var/lib/apt/lists/*
DOCKERFILE

# No host environment, secret or npm login enters the build.
env -i PATH="$PATH" HOME="$WORK/home" XDG_CONFIG_HOME="$WORK/home/config" DOCKER_HOST="$(docker context inspect --format '{{.Endpoints.docker.Host}}')" \
  act workflow_dispatch --job publish --workflows .github/workflows/npm-publish-wasm.yml \
    --platform "ubuntu-24.04=$IMAGE" --pull=false --container-architecture linux/amd64 \
    --container-options "--volume $WORK/release:/release" --container-daemon-socket=- --rm --no-cache-server \
    --env-file /dev/null --secret-file /dev/null --var-file /dev/null --input-file /dev/null

PACKAGE="$WORK/release/flatc-wasm-$VERSION.tgz"
TAG=$(cat "$WORK/release/dist-tag")
[ -s "$PACKAGE" ]
INTEGRITY="sha512-$(openssl dgst -sha512 -binary "$PACKAGE" | openssl base64 -A)"
echo "== tested package $PACKAGE"
echo "   dist-tag $TAG, $INTEGRITY"
if [ -n "$DRY" ]; then echo "Dry run: not published"; exit 0; fi

PUBLISH=(npm publish "$PACKAGE" --access public --tag "$TAG" --ignore-scripts)
"${PUBLISH[@]}" || { echo "Not published. No rebuild is needed, repeat: ${PUBLISH[*]}" >&2; exit 1; }
for _ in $(seq 30); do
  LIVE=$(npm view "flatc-wasm@$VERSION" dist.integrity --prefer-online 2>/dev/null || true)
  [ -n "$LIVE" ] && break
  sleep 10
done
[ "$LIVE" = "$INTEGRITY" ] || { echo "npm does not show this package yet: '$LIVE'" >&2; exit 1; }
echo "== flatc-wasm@$VERSION is live on npm"
PACKAGE=
