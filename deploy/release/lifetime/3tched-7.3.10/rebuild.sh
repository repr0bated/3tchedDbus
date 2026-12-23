#!/bin/bash
# Rebuild in a new, separate workspace; never install on the live host.
set -euo pipefail
umask 077
[[ $# == 1 ]] || { echo "usage: $0 /absolute/new/workspace" >&2; exit 2; }
[[ $1 == /* && ! -e $1 ]] || { echo "workspace must be a new absolute path" >&2; exit 2; }
recipe=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
w=$1
mkdir -p "$w"/{objects,staging}
cp "$recipe"/{running.config,lifetime-7.3.10.patch,inputs.sha256,config-diff.txt,source-commit.txt} "$w/"
cp "$recipe/kernel.config" "$w/objects/.config"
cd "$w"
export GIT_TERMINAL_PROMPT=0
git clone --depth=1 --single-branch --branch 7.3.10-xanmod2 --no-tags https://gitlab.com/xanmod/linux.git source
[[ $(git -C source rev-parse HEAD) == 5e1366baef5e1147be761bf8779ff2d08d027691 ]]
git -C source apply --index "$w/lifetime-7.3.10.patch"
# Preserve the original build procedure with the workspace path generalized.
sed 's|^w=/srv/git/xanmod-3tched-7.3.10-20261223$|w=$(cd "$(dirname "${BASH_SOURCE[0]}")" \&\& pwd)|' "$recipe/build-original.sh" > "$w/build.sh"
chmod 700 "$w/build.sh"
nice -n 15 ionice -c 3 "$w/build.sh" 2>&1 | tee "$w/build.log"
