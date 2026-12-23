#!/bin/bash
set -euo pipefail
umask 077
w=/srv/git/xanmod-3tched-7.3.10-20261223
cd "$w"
export ARCH=x86_64 LLVM=-19 KBUILD_BUILD_USER=3tched KBUILD_BUILD_HOST=antix1 KBUILD_BUILD_VERSION=1
export SOURCE_DATE_EPOCH=$(git -C source show -s --format=%ct HEAD)
export KBUILD_BUILD_TIMESTAMP=$(date -u -d "@$SOURCE_DATE_EPOCH")
[[ $(git -C source rev-parse HEAD) == $(cat source-commit.txt) ]]
[[ -z $(git -C source diff --name-only --diff-filter=U) ]]
[[ -z $(git -C source diff --name-only) ]]
git -C source diff --cached --check
sha256sum -c inputs.sha256
trap 'rc=$?; printf "BUILD_EXIT=%s\n" "$rc"; date -u --iso-8601=seconds; exit "$rc"' EXIT
printf 'BUILD_START %s\n' "$(date -u --iso-8601=seconds)"
make -C source O="$w/objects" -j4 fs/btrfs/
echo BTRFS_COMPILE_COMPLETE
make -C source O="$w/objects" -j4 bzImage modules
echo KERNEL_COMPILE_COMPLETE
make -C source O="$w/objects" INSTALL_MOD_PATH="$w/staging" INSTALL_MOD_STRIP=1 modules_install
cp objects/arch/x86/boot/bzImage staging/bzImage
cp objects/.config staging/kernel.config
cp objects/System.map staging/System.map
cp source-commit.txt lifetime-7.3.10.patch inputs.sha256 config-diff.txt build.sh staging/
cp objects/include/config/kernel.release staging/kernel.release
python3 - <<'PY'
import hashlib,json,pathlib,subprocess
stage=pathlib.Path('staging')
release=(stage/'kernel.release').read_text().strip()
assert '3tched-lifetime2' in release
manifest={'release':release,'source_commit':pathlib.Path('source-commit.txt').read_text().strip(),'base_config_sha256':hashlib.sha256(pathlib.Path('running.config').read_bytes()).hexdigest(),'tools':{x:subprocess.check_output([x,'--version'],text=True).splitlines()[0] for x in ('clang-19','ld.lld-19','pahole')},'outputs_sha256':{str(x.relative_to(stage)):hashlib.sha256(x.read_bytes()).hexdigest() for x in stage.rglob('*') if x.is_file() and not x.is_symlink()},'status':'staged only, not installed or booted; runtime and postdeployment checks deferred'}
(stage/'build-provenance.json').write_text(json.dumps(manifest,indent=2)+'\n')
print('STAGED_RELEASE='+release,flush=True)
PY
echo BUILD_COMPLETE
