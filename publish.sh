#!/bin/bash
# publish.sh APP: publishes one app's release from the files in APP/ and pushes its AUR packages.
# Builds and installs nothing. Safe to run again: finished steps are skipped.
set -euo pipefail
cd "$(dirname "$0")/$1"
. ./release.conf   # REPO VERSION COMMIT TITLE GENERATE SOURCE_SUM_IN PRERELEASE
R=asafelobotomy/$REPO T=v$VERSION
sha256sum -c --quiet FILES.sha256
if compgen -G 'assets/*.part-*' >/dev/null; then
  for f in assets/*.part-aa; do n=${f%.part-aa}; cat "$n".part-* >"$n"; rm "$n".part-*; done
  grep -v '\.part-' FILES.sha256 >f.tmp || true; (cat f.tmp; sed 's|  |  assets/|' ASSETS.sha256) | sort -u -k2 >FILES.sha256; rm f.tmp
fi
(cd assets && sha256sum -c ../ASSETS.sha256)
[ "$(ls assets | sort)" = "$(sed 's/^[^ ]*  //' ASSETS.sha256 | sort)" ] || { echo "assets/ holds other files"; exit 1; }
if ! gh release view "$T" --repo "$R" >/dev/null 2>&1; then
  if c=$(gh api "repos/$R/commits/$T" --jq .sha 2>/dev/null); then [ "$c" = "$COMMIT" ] || { echo "tag $T is on $c, not $COMMIT"; exit 1; }; fi
  n=(--notes-file NOTES.md); [ "$GENERATE" = 1 ] && n=(--generate-notes); [ "$GENERATE" = both ] && n+=(--generate-notes)
  [ -n "${PRERELEASE:-}" ] && n+=(--prerelease)
  gh release create "$T" --repo "$R" --target "$COMMIT" --title "$TITLE" "${n[@]}" assets/*
fi
[ "$(gh api "repos/$R/commits/$T" --jq .sha)" = "$COMMIT" ] || { echo "the tag is on another commit"; exit 1; }
gh api "repos/$R/releases/tags/$T" --jq '.assets[] | (.digest|sub("sha256:";"")) + "  " + .name' | sort -k2 >published
diff <(sort -k2 ASSETS.sha256) published || { echo "published files differ from the ones built"; exit 1; }
echo "RELEASE OK $(gh release view "$T" --repo "$R" --json url --jq .url)"
if [ -n "${SOURCE_SUM_IN:-}" ]; then
  s=$(curl -fsSL --retry 5 --retry-all-errors "https://github.com/$R/archive/refs/tags/$T.tar.gz" | sha256sum | cut -d' ' -f1)
  grep -q "$s" "aur/$SOURCE_SUM_IN/PKGBUILD" || { echo "GitHub's source archive ($s) isn't the one in the PKGBUILD"; exit 1; }
fi
export SSH_AUTH_SOCK=$HOME/.ssh/proton-pass-ssh-agent.sock
for d in aur/*/; do
  p=$(basename "$d"); k=$(mktemp -d)
  git clone -q "ssh://aur@aur.archlinux.org/$p.git" "$k"
  cp -r "$d". "$k/"; git -C "$k" add -A
  if git -C "$k" diff --cached --quiet; then echo "AUR $p already current"; continue; fi
  git -C "$k" commit -qm "$VERSION"; git -C "$k" push -q origin HEAD:master
  echo "AUR OK $p $(git -C "$k" rev-parse --short HEAD)"
done
echo "DONE $1 $VERSION"
