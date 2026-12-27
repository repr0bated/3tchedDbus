#!/usr/bin/env bash
# Stage text assets only in a new directory. No guest, compositor or Omarchy commands.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: bash prepare.sh NEW_GUEST_HOME_OVERLAY' >&2; exit 1; }
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
src=$here/upstream
out=$1
umask 022
mkdir -m 0700 -- "$out"
hypr=$out/.config/hypr
omarchy=$out/.local/share/omarchy
theme=$out/.config/omarchy/current/theme
toggles=$out/.local/state/omarchy/toggles/hypr
install -d -- "$hypr" "$omarchy/default" "$theme" "$toggles"
install -m 0644 -- "$src/LICENSE" "$here/source.pin" "$omarchy/"
cp -R -- "$src/default/hypr" "$omarchy/default/"
install -m 0644 -- "$src/default/hypr/toggles/flags.conf" "$toggles/"

# Leave portal consent policy to the guest: do not install upstream xdph.conf.
install -m 0644 -- "$src"/config/hypr/{autostart,bindings,hypridle,hyprland,hyprlock,hyprsunset,input,looknfeel,monitors}.conf \
    "$here/remote-bindings.conf" "$hypr/"
printf '\nsource = ~/.config/hypr/remote-bindings.conf\n' >> "$hypr/hyprland.conf"

# Render only the three sourced theme files using the pinned Omarchy palette.
install -m 0644 -- "$src/themes/tokyo-night/colors.toml" "$theme/"
rules=()
while IFS=' =' read -r name value || [[ -n $name ]]; do
    [[ -n $name ]] || continue
    [[ $name =~ ^[a-z0-9_]+$ && $value =~ ^\"#([0-9a-fA-F]{6})\"$ ]] || {
        echo 'Unsupported Omarchy palette entry' >&2; exit 1;
    }
    hex=${BASH_REMATCH[1]}
    printf -v rgb '%d,%d,%d' "0x${hex:0:2}" "0x${hex:2:2}" "0x${hex:4:2}"
    rules+=(-e "s|{{ $name }}|#$hex|g" -e "s|{{ ${name}_strip }}|$hex|g" -e "s|{{ ${name}_rgb }}|$rgb|g")
done < "$theme/colors.toml"
for file in gum.env.conf hyprland.conf hyprlock.conf; do
    sed "${rules[@]}" "$src/default/themed/$file.tpl" > "$theme/$file"
done
