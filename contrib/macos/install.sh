#!/usr/bin/env bash
# Install or upgrade Secret Vault for you on macOS, from the unpacked
# .tar.gz (no admin rights):
#
#   ./install.sh
#
# Secret Vault.app goes to ~/Applications, the vault, vaultd, vault-gpg and
# vault-sync commands to ~/.local/bin (as links into the app), and launch
# agents start vaultd and the sync helper when you sign in. Upgrading is the
# same command from a newer archive: it replaces the app, keeps your vault and
# settings, and restarts both.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
new=$(cat "$here/VERSION")
apps=$HOME/Applications
app="$apps/Secret Vault.app"
bin=$HOME/.local/bin
agents=$HOME/Library/LaunchAgents
logs=$HOME/Library/Logs
domain=gui/$(id -u)

if [ -e /Library/LaunchAgents/dev.passwordvault.vaultd.plist ]; then
    echo "Secret Vault is installed for all accounts from the .pkg installer. Upgrade it with a newer .pkg, or remove it first:" >&2
    echo "  sudo \"/Applications/Secret Vault.app/Contents/Resources/uninstall.sh\"" >&2
    exit 1
fi

old=
if [ -x "$app/Contents/MacOS/vaultd" ]; then
    old=$("$app/Contents/MacOS/vaultd" --version 2>/dev/null | awk '{ print $2 }') || true
fi
if [ -n "$old" ] && [ "$old" != "$new" ] &&
    [ "$(printf '%s\n%s\n' "${old%%-*}" "${new%%-*}" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n1)" != "${new%%-*}" ]; then
    read -r -p "Secret Vault $old is installed, newer than $new. An older version may not open a vault the newer one saved. Install anyway? [y/N] " a
    [ "$a" = y ] || [ "$a" = Y ] || exit 1
fi

# Stop both before replacing them; they start again below. A sync helper
# started by hand is stopped too.
for name in vaultd vault-sync; do
    launchctl bootout "$domain/dev.passwordvault.$name" 2>/dev/null || true
done
pkill -x -U "$(id -u)" vault-sync 2>/dev/null || true

mkdir -p "$apps" "$bin" "$agents" "$logs"
rm -rf "$app.new"
cp -R "$here/Secret Vault.app" "$app.new"
# Downloaded with a browser, the files carry a quarantine flag that makes
# macOS refuse unsigned programs; this copy is one you chose to install.
xattr -dr com.apple.quarantine "$app.new" 2>/dev/null || true
rm -rf "$app"
mv "$app.new" "$app"
for b in vault vaultd vault-gpg vault-sync; do
    ln -sf "$app/Contents/MacOS/$b" "$bin/$b"
done

for name in vaultd vault-sync; do
    # The placeholder in the agent: VAULTD or VAULT_SYNC.
    key=$(echo "$name" | tr 'a-z-' 'A-Z_')
    agent=$agents/dev.passwordvault.$name.plist
    sed "s|<string>$key</string>|<string>$app/Contents/MacOS/$name</string>|; s|<string>LOG</string>|<string>$logs/$name.log</string>|" \
        "$here/share/dev.passwordvault.$name.plist" >"$agent"
    launchctl bootstrap "$domain" "$agent"
done

if [ -n "$old" ] && [ "$old" != "$new" ]; then
    echo "Secret Vault upgraded from $old to $new; vaultd and the sync helper restarted."
else
    echo "Secret Vault $new installed in $apps. vaultd and the sync helper start now and at each sign-in."
fi
case ":$PATH:" in *":$bin:"*) ;; *) echo "Add $bin to your PATH to run vault: echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.zprofile" ;; esac
