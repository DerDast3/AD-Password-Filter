#!/usr/bin/env bash
# madeByDast ADpass - release tooling
# reads the version from common/version.h, verifies the binaries in the
# Release/ folder (completeness, PE x64, embedded version resource,
# freshness) and publishes a GitHub release.
#
# Aufruf:
#   ./make_release.sh                 Zip bauen + Release veroeffentlichen
#   ./make_release.sh --dry-run       alles pruefen/anzeigen, nichts hochladen
#   ./make_release.sh --draft         Release als Entwurf anlegen (nicht publizieren)
#   ./make_release.sh --force         Neuzustands-Pruefung (mtime) uebersteuern
#
# requirements: curl, jq, zip, python3; github.txt (line 2 = repo URL,
# line 5 = token, never displayed).

set -u

FORCE=0; DRY=0; DRAFT=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    --draft)   DRAFT=1 ;;
    --force)   FORCE=1 ;;
    *) echo "unknown option: $a (allowed: --dry-run, --draft, --force)"; exit 1 ;;
  esac
done

cd "$(dirname "$0")"

FAIL() { echo "ERROR: $*" >&2; exit 1; }

# ---------- 1. Version from common/version.h ----------
VH=common/version.h
[ -f "$VH" ] || FAIL "$VH missing"
VMAJOR=$(sed -n 's/^#define ADP_VERSION_MAJOR \([0-9][0-9]*\)$/\1/p' "$VH")
VMINOR=$(sed -n 's/^#define ADP_VERSION_MINOR \([0-9][0-9]*\)$/\1/p' "$VH")
VPATCH=$(sed -n 's/^#define ADP_VERSION_PATCH \([0-9][0-9]*\)$/\1/p' "$VH")
VPRE=$(sed -n 's/^#define ADP_VERSION_PRERELEASE "\(.*\)"$/\1/p' "$VH")
[ -n "$VMAJOR" ] && [ -n "$VMINOR" ] && [ -n "$VPATCH" ] || FAIL "version not readable from $VH"
VERSION="$VMAJOR.$VMINOR.$VPATCH$VPRE"
TAG="v$VERSION"
ZIPNAME="adpass-$VERSION-win64.zip"
IS_PRERELEASE=$(sed -n 's/^#define ADP_VERSION_IS_PRERELEASE \([01]\)$/\1/p' "$VH")
echo "Version from common/version.h: $VERSION  (tag $TAG, prerelease=$IS_PRERELEASE)"

# ---------- 2. Release-Ordner pruefen ----------
RELDIR=Release
FILES=(dastsPwdFilter.dll ADpassSvc.exe harness.exe ADpassGui.exe)
[ -d "$RELDIR" ] || FAIL "$RELDIR/ does not exist"

# nur build-relevante Commits zaehlen (Doku-/Notes-Commits invalidieren keine Binaries)
BUILD_RELEVANT="Makefile build_vs2022.bat common pwdfilter pwsvc gui test"
COMMIT_TS=$(git log -1 --format=%ct -- $BUILD_RELEVANT 2>/dev/null || echo 0)
echo "Last build-relevant commit: $(date -u -d @$COMMIT_TS '+%Y-%m-%d %H:%M:%S UTC' 2>/dev/null || echo "$COMMIT_TS")"

declare -a FILEVER_TXT=()
IDX=0
for f in "${FILES[@]}"; do
  p="$RELDIR/$f"
  [ -f "$p" ] || FAIL "$p missing - run build_vs2022.bat first and copy the 3 files"

  OUT=$(python3 - "$p" "$VERSION" "$FORCE" <<'PYCHK'
import struct, sys, os, datetime
path, version = sys.argv[1], sys.argv[2]
force = sys.argv[3] == '1'
data = open(path, 'rb').read()
if len(data) < 0x40 or data[:2] != b'MZ':
    sys.exit("no MZ header")
pe = struct.unpack_from('<I', data, 0x3c)[0]
if pe + 6 > len(data) or data[pe:pe+4] != b'PE\x00\x00':
    sys.exit("no PE signature")
machine = struct.unpack_from('<H', data, pe + 4)[0]
if machine != 0x8664:
    sys.exit(f"not an x64 PE (machine=0x{machine:04x})")
if version.encode('utf-16-le') not in data:
    sys.exit(f"version resource does not contain '{version}' - binary too old? (version.h changed but not rebuilt?)")

# VS_FIXEDFILEINFO: Signatur 0xFEEF04BD; +8 dwFileVersionMS (major<<16|minor), +12 dwFileVersionLS (patch<<16|build)
i = data.find(b'\xbd\x04\xef\xfe')
if i < 0 or i + 16 > len(data):
    sys.exit("no VS_FIXEDFILEINFO found")
ms, ls = struct.unpack_from('<II', data, i + 8)
f3, f4 = ls >> 16, ls & 0xFFFF

mtday = datetime.datetime.fromtimestamp(os.path.getmtime(path), datetime.UTC).date()
sign_day = datetime.date(1900, 1, 1) + datetime.timedelta(days=f4)

if f3 == 0 and f4 == 0:
    print("unsigned")
else:
    if sign_day < mtday - datetime.timedelta(days=1) and not force:
        sys.exit(f"signing date {sign_day.isoformat()} is before the build date {mtday.isoformat()} - implausible (--force to override)")
    print(f"signed, FileVersion {ms >> 16}.{ms & 0xFFFF}.{f3}.{f4}, signing date {sign_day.isoformat()}")

# Authenticode signer gate: GitHub releases need the PRIVATE certificate (Certum).
# Company builds are signed with DigiCert and must never be uploaded (HANDOFF #51).
ddir_off = (pe + 24) + (112 if struct.unpack_from('<H', data, pe + 24)[0] == 0x20b else 96)
va, csize = struct.unpack_from('<II', data, ddir_off + 4 * 8)
signer = "none"
if csize > 0 and va + csize <= len(data):
    blob = data[va:va + csize]
    has_c = b'Certum' in blob
    has_d = b'DigiCert' in blob
    if has_c and not has_d:
        signer = "Certum"
    elif has_d and not has_c:
        signer = "DigiCert"
    elif has_c and has_d:
        signer = "Certum+DigiCert(TSA?)"
    else:
        signer = "unknown"
print(f"signer={signer}")
PYCHK
)
  [ $? -eq 0 ] || FAIL "$p: check failed: $OUT"

  # signature gate (HANDOFF #51): GitHub = private Certum Authenticode only
  case "$OUT" in
    *signer=DigiCert*)
      FAIL "$f: signed with the COMPANY certificate (DigiCert) - GitHub releases need the private Certum Authenticode; rebuild at home and re-sign (--force does NOT override this gate)" ;;
    *signer=none*)
      FAIL "$f: no Authenticode signature found - sign with the private Certum certificate before release" ;;
    *signer=Certum+DigiCert*)
      echo "  NOTE: Certum signer + DigiCert element (timestamp authority?) - OK, signer is Certum" ;;
    *signer=Certum*)
      echo "  signer: Certum (private) - OK" ;;
    *signer=unknown*)
      FAIL "$f: signature present but neither Certum nor DigiCert found - check the signing setup" ;;
  esac

  FILE_TS=$(stat -c %Y "$p")
  if [ "$FILE_TS" -lt "$COMMIT_TS" ] && [ "$FORCE" -ne 1 ]; then
    FAIL "$p is older than the last build-relevant commit - really freshly built? (--force to override)"
  fi
  echo "OK: $f  ($(stat -c '%s' "$p") Bytes, $OUT)"
  FILEVER_TXT+=("$OUT")
done

# ---------- 3. Hashes ----------
echo
echo "SHA256:"
HASHES=""
IDX=0
for f in "${FILES[@]}"; do
  h=$(sha256sum "$RELDIR/$f" | cut -d' ' -f1)
  fv="${FILEVER_TXT[$IDX]:-}"
  IDX=$((IDX+1))
  HASHES="$HASHES
| \`$f\` | \`$h\` | $fv |"
  echo "  $h  $f  ($fv)"
done

# ---------- 4. Zip bauen ----------
ZIPPATH="$RELDIR/$ZIPNAME"
rm -f "$ZIPPATH"
zip -j -q "$ZIPPATH" \
  "$RELDIR/dastsPwdFilter.dll" "$RELDIR/ADpassSvc.exe" "$RELDIR/harness.exe" "$RELDIR/ADpassGui.exe" \
  README.md INSTALL.md DOKU.md LICENSE || FAIL "Zip-Erstellung fehlgeschlagen"
echo
echo "Zip erstellt: $ZIPPATH ($(stat -c '%s' "$ZIPPATH") Bytes)"
[ -f "$ZIPPATH" ] || FAIL "Zip fehlt nach Erstellung"

# ---------- 5. Credentials (still) ----------
[ -f github.txt ] || FAIL "github.txt missing (line 2 = repo URL, line 5 = token)"
REPO_URL=$(sed -n '2p' github.txt | tr -d '\r\n')
TOKEN=$(sed -n '5p' github.txt | tr -d '\r\n')
case "$REPO_URL" in https://github.com/*) ;; *) FAIL "repo URL has unexpected format";; esac
case "$TOKEN" in github_pat_*|ghp_*) ;; *) FAIL "token has unexpected format";; esac
REPO_PATH="${REPO_URL#https://github.com/}"
REPO_PATH="${REPO_PATH%.git}"
API="https://api.github.com/repos/$REPO_PATH"
mask() { sed "s|$TOKEN|***MASKED***|g"; }

# ---------- 6. Zusammenfassung / Abbruch bei --dry-run ----------
echo
echo "=== Summary =================================================="
echo " Version:     $VERSION"
echo " Tag:         $TAG"
echo " Release:     madeByDast ADpass $VERSION  (prerelease=$IS_PRERELEASE, draft=$DRAFT)"
echo " Assets:      ${FILES[*]} $ZIPNAME"
echo " Ziel:        $REPO_PATH"
echo "========================================================================"
if [ "$DRY" -eq 1 ]; then
  echo "--dry-run: nothing was uploaded."
  exit 0
fi

[ -t 0 ] && { printf "Proceed? [y/N] "; read -r ans; case "$ans" in y|Y|yes|j|J) ;; *) echo "Aborted."; exit 1;; esac; }

# ---------- 7. Tag anlegen/pushen ----------
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  echo "Tag $TAG already exists locally."
else
  git tag -a "$TAG" -m "madeByDast ADpass $VERSION" || FAIL "Tag-Erstellung fehlgeschlagen"
fi
echo "Pushing tag $TAG..."
GIT_TERMINAL_PROMPT=0 git -c credential.helper= push "https://x-access-token:${TOKEN}@github.com/${REPO_PATH}.git" "refs/tags/$TAG" 2>&1 | mask || FAIL "tag push failed (token permission 'Contents: Read & Write' set?)"

# ---------- 8. Release anlegen ----------
PRE_JSON=false; [ "$IS_PRERELEASE" = "1" ] && PRE_JSON=true
DR_JSON=false;  [ "$DRAFT" -eq 1 ] && DR_JSON=true
BODY=$(jq -n --arg tag "$TAG" --arg name "madeByDast ADpass $VERSION" \
       --arg body "$(cat RELEASE_NOTES.md)$HASHES" \
       --argjson pre "$PRE_JSON" --argjson draft "$DR_JSON" \
       '{tag_name:$tag, name:$name, body:$body, prerelease:$pre, draft:$draft}')

echo "Creating release $TAG..."
RESP=$(curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" \
       "$API/releases" -d "$BODY" | mask)
REL_ID=$(printf '%s' "$RESP" | jq -r '.id // empty')
if [ -z "$REL_ID" ]; then
  MSG=$(printf '%s' "$RESP" | jq -r '.message // "unknown error"')
  if printf '%s' "$RESP" | grep -q "already_exists"; then
    echo "Release $TAG already exists - using it."
    RESP=$(curl -sS -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" \
           "$API/releases/tags/$TAG" | mask)
    REL_ID=$(printf '%s' "$RESP" | jq -r '.id // empty')
    [ -n "$REL_ID" ] || FAIL "existing release not found: $MSG"
  else
    FAIL "release creation failed: $MSG"
  fi
fi
echo "Release-ID: $REL_ID"

# ---------- 9. Assets hochladen ----------
for f in "${FILES[@]}" "$ZIPNAME"; do
  echo "Uploading: $f ..."
  R=$(curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/octet-stream" \
      --data-binary "@$RELDIR/$f" "https://uploads.github.com/repos/$REPO_PATH/releases/$REL_ID/assets?name=$f" | mask)
  OKN=$(printf '%s' "$R" | jq -r '.name // empty')
  [ -n "$OKN" ] || FAIL "upload of $f failed: $(printf '%s' "$R" | jq -r '.message // "?"')"
done

echo
[ "$DRAFT" -eq 1 ] && echo "Release created as DRAFT - check it under Releases on GitHub and publish it." \
                  || echo "Release $TAG is published."
echo "https://github.com/$REPO_PATH/releases"
