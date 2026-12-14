#!/usr/bin/env bash
# Runs in the disposable builder stage, not on the experiment host.
set -euo pipefail
export LC_ALL=C
adapter=/trp-source
scratch=/trp-getdeps
source=/src/proxygen
runtime=/trp-runtime
mkdir -p "$scratch/repos" /src

# The pinned C++ builder has no GNU M4. getdeps builds Autoconf for
# transitive dependencies but its manifest does not supply this bootstrap tool.
# Use a checked upstream archive, not a mutable distro package index.
m4_sha=63aede5c6d33b6d9b13511cd0be2cac046f2e70fd0a07aa9573a04a82783af96
curl --fail --silent --show-error --location --retry 2 \
    https://ftp.gnu.org/gnu/m4/m4-1.4.19.tar.xz -o "$scratch/m4.tar.xz"
printf '%s  %s\n' "$m4_sha" "$scratch/m4.tar.xz" | sha256sum --check --strict
tar -xJf "$scratch/m4.tar.xz" -C "$scratch"
(
    cd "$scratch/m4-1.4.19"
    ./configure --prefix="$scratch/bootstrap"
    make -j2
    make -j2 install
)
export PATH="$scratch/bootstrap/bin:$PATH"
m4 --version

# Preseed getdeps' git layout with shallow exact objects. Using the manifest
# fetcher's default path would clone the moving default branch first.
while read -r dep repo sha; do
    [[ $sha =~ ^[0-9a-f]{40}$ && $repo == https://github.com/* ]]
    path=${repo#https://}
    path="$scratch/repos/${path//\//-}"
    if [[ $dep == proxygen ]]; then
        path=$source
    fi
    git init -q "$path"
    git -C "$path" remote add origin "$repo"
    git -C "$path" fetch --no-tags --depth=1 origin "$sha"
    git -C "$path" checkout --quiet --detach FETCH_HEAD
    test "$(git -C "$path" rev-parse HEAD)" = "$sha"
    printf 'trp source %s %s\n' "$dep" "$sha"
done < "$adapter/sources.lock"
git -C "$scratch/repos/github.com-facebook-mvfst.git" apply "$adapter/mech-probe.patch"

cd "$source"
getdeps=(python3 build/fbcode_builder/getdeps.py)
options=(--scratch-path "$scratch" --allow-system-packages --no-tests)
# Catch an unexpected unpinned Git dependency before the build.
dependency_list=$("${getdeps[@]}" list-deps "${options[@]}" proxygen)
while read -r dep; do
    manifest="build/fbcode_builder/manifests/$dep"
    if grep -q '^\[git\]' "$manifest"; then
        grep -q "^$dep " "$adapter/sources.lock"
    fi
done <<< "$dependency_list"
while read -r dep repo sha; do
    if [[ $dep == proxygen ]]; then
        continue
    fi
    # Preserve exact revisions even if this getdeps invocation is made with
    # another current-project scope. Each [git] section is unique at these pins.
    python3 - "$dep" "$repo" "$sha" <<'PY'
import re
import sys
from pathlib import Path
name, repo, sha = sys.argv[1:]
manifest = Path('build/fbcode_builder/manifests') / name
source = manifest.read_text()
match = re.search(r'^\[git\]\n([^[]+)', source, re.M)
if match is None:
    raise ValueError('missing git configuration: ' + name)
section = match[1]
if 'repo_url = ' + repo + '\n' not in section:
    raise ValueError('unexpected git remote: ' + name)
locked = re.sub(r'^rev\s*=.*\n', '', section, flags=re.M)
manifest.write_text(source[:match.start(1)] + 'rev = ' + sha + '\n' + locked + source[match.end(1):])
PY
done < "$adapter/sources.lock"

# The pinned HQ sample forwards an uninitialized session_ pointer to a
# non-empty readiness observer. Forward the actual H3 session argument.
git apply "$adapter/hq-ready-callback.patch"
mkdir -p proxygen/httpserver/samples/hq/trp
cp "$adapter/Worker.cpp" "$adapter/Server.cpp" "$adapter/RecoveryLog.h" proxygen/httpserver/samples/hq/trp/
cp "$adapter/targets.cmake" proxygen/httpserver/trp-targets.cmake
printf '\ninclude(${CMAKE_CURRENT_SOURCE_DIR}/trp-targets.cmake)\n' >> proxygen/httpserver/CMakeLists.txt

# Only compile the two endpoint link closures for Proxygen. getdeps installs
# dependencies and frees their build trees as they finish. Do not layer the
# scratch tree or copy it to runtime.
"${getdeps[@]}" build "${options[@]}" --num-jobs 2 --build-type Release --free-up-disk \
    --current-project proxygen --src-dir "$source" \
    --cmake-target trp-mvfst-worker --cmake-target trp-mvfst-server proxygen

install -D /trp-native/trp-mvfst-worker "$runtime/usr/local/libexec/trp-mvfst-worker"
install -D /trp-native/trp-mvfst-server "$runtime/usr/local/bin/trp-mvfst-server"
install -D "$adapter/trp-mvfst-adapter" "$runtime/usr/local/bin/trp-mvfst-adapter"
strip --strip-debug "$runtime/usr/local/libexec/trp-mvfst-worker" "$runtime/usr/local/bin/trp-mvfst-server"
install -D /usr/bin/python3.12 "$runtime/usr/bin/python3.12"
ln -s python3.12 "$runtime/usr/bin/python3"
mkdir -p "$runtime/usr/lib" "$runtime/opt/trp/lib" "$runtime/usr/lib/ssl"
cp -a /usr/lib/python3.12 "$runtime/usr/lib/"
install -D /usr/bin/openssl "$runtime/usr/bin/openssl"
install -D -m 0644 /etc/ssl/openssl.cnf "$runtime/etc/ssl/openssl.cnf"
ln -s /etc/ssl/openssl.cnf "$runtime/usr/lib/ssl/openssl.cnf"
install -D -m 0644 "$adapter/sources.lock" "$runtime/opt/trp/sources.lock"

copy_libraries() {
    local binary=$1 report soname path dest
    report=$(ldd "$binary")
    if grep -q 'not found' <<< "$report"; then
        printf 'unresolved runtime dependency: %s\n%s\n' "$binary" "$report" >&2
        return 1
    fi
    while read -r soname path; do
        # Use the base's matched loader/glibc set rather than overlaying it.
        case "$soname" in
            libc.so.6|libm.so.6|libmvec.so.1|libpthread.so.0|libdl.so.2|librt.so.1|libresolv.so.2|libutil.so.1) continue ;;
        esac
        dest="$runtime/opt/trp/lib/$soname"
        if [[ -e $dest ]]; then
            cmp "$path" "$dest"
        else
            cp -L "$path" "$dest"
        fi
    done < <(awk '$2 == "=>" && $3 ~ /^\// {print $1, $3}' <<< "$report")
}

# Runtime must not accidentally select a different library of the same SONAME
# between the distro interpreter and the native endpoint. Fail on collisions.
copy_libraries /usr/bin/python3.12
copy_libraries /usr/bin/openssl
while IFS= read -r file; do
    copy_libraries "$file"
done < <(find /usr/lib/python3.12 -type f -name '*.so' | sort)
native_libs=$(find "$scratch/installed" -type d \( -name lib -o -name lib64 \) | sort | paste -sd:)
LD_LIBRARY_PATH=$native_libs copy_libraries /trp-native/trp-mvfst-worker
LD_LIBRARY_PATH=$native_libs copy_libraries /trp-native/trp-mvfst-server

rm -rf "$scratch" "$source" /trp-native
