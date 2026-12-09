#!/usr/bin/env bash
# CI check, as root or with sudo, after the .deb or Arch package was
# installed: the system service is set up the way the user guide says.
#
#   contrib/linux/check-system-service.sh deb|arch
#
# "deb" runs on a runner with systemd: the person who ran "sudo apt install"
# has vaultd@them running as vault-them, and a second person gets their own.
# "arch" runs in a container without systemd: the files, group and polkit
# policy only.
set -euo pipefail
kind=${1:?deb or arch}
as_root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }
fail() { echo "FAIL: $*" >&2; exit 1; }

getent group vault >/dev/null || fail "no vault group"
test -x /usr/bin/vaultd || fail "no /usr/bin/vaultd"
command -v vault-setup-user >/dev/null || fail "no vault-setup-user"
test -f /usr/lib/systemd/system/vaultd@.service || fail "no vaultd@.service"
grep -q '^User=vault-%i$' /usr/lib/systemd/system/vaultd@.service || fail "vaultd@ does not run as vault-%i"
test -f /usr/lib/udev/rules.d/70-vault-fido.rules || fail "no udev rule"
policy=/usr/share/polkit-1/actions/dev.passwordvault.quick-unlock.policy
test -f "$policy" || fail "no quick unlock policy"

if [ "$kind" = arch ]; then
    echo "OK: package files, group and policy are in place."
    exit 0
fi

me=${SUDO_USER:-${USER:-runner}}
[ "$me" != root ] || me=runner
# apt ran under sudo, so the package set up vaultd for this person.
systemctl -q is-active "vaultd@$me" || { journalctl -u "vaultd@$me" -n 30 --no-pager; fail "vaultd@$me is not running"; }
pid=$(systemctl show -p MainPID --value "vaultd@$me")
# (ps shortens long user names, so compare UIDs.)
test "$(ps -o uid= -p "$pid" | tr -d ' ')" = "$(id -u "vault-$me")" || fail "vaultd@$me does not run as vault-$me"
test "$(as_root stat -c %U "/var/lib/vault/$me")" = "vault-$me" || fail "vault folder not owned by vault-$me"
grep -q "unix-user:vault-$me" "$policy" || fail "policy does not name vault-$me"
# Clients find the system service without VAULT_SOCKET.
env -u VAULT_SOCKET vault status || fail "vault status could not reach vaultd@$me"
# Make, lock and unlock a vault under the unit's sandbox, syscall filter
# included: the keys go into memfd_secret memory, which once made a filter
# without it kill vaultd on the first unlock.
pw='Correct horse battery staple 1984!'
printf '%s\n' "$pw" | env -u VAULT_SOCKET vault init >/dev/null ||
    { journalctl -u "vaultd@$me" -n 30 --no-pager; fail "vault init failed under vaultd@$me"; }
env -u VAULT_SOCKET vault lock >/dev/null
printf '%s\n' "$pw" | env -u VAULT_SOCKET vault unlock >/dev/null ||
    { journalctl -u "vaultd@$me" -n 30 --no-pager; fail "vault unlock failed under vaultd@$me"; }
systemctl -q is-active "vaultd@$me" || fail "vaultd@$me stopped during the unlock"

# A second person gets a separate account and daemon.
as_root useradd -m alex-example 2>/dev/null || true
as_root vault-setup-user enable alex-example
pid2=$(systemctl show -p MainPID --value vaultd@alex-example)
test "$(ps -o uid= -p "$pid2" | tr -d ' ')" = "$(id -u vault-alex-example)" || fail "second vaultd is not vault-alex-example"
test "$(id -u vault-alex-example)" != "$(id -u "vault-$me")" || fail "the two share an account"
grep -q "unix-user:vault-alex-example" "$policy" || fail "policy does not name the second account"
as_root vault-setup-user list

# Someone who used the per-user service with cloud sync: the vault and the
# cloud folder both move, and the sync helper runs as their account.
as_root useradd -m sam-example 2>/dev/null || true
as_root install -d -o sam-example -m700 ~sam-example/.local/share/vault/cloud
echo placeholder | as_root tee ~sam-example/.local/share/vault/vault.svault >/dev/null
echo placeholder | as_root tee ~sam-example/.local/share/vault/cloud/device.conf >/dev/null
# (As in a real home, the folders on the way belong to the person.)
as_root chown -R sam-example: ~sam-example/.local
as_root vault-setup-user enable sam-example
test "$(as_root stat -c %U /var/lib/vault/sam-example/cloud/device.conf)" = vault-sam-example ||
    fail "cloud folder did not move to /var/lib/vault/sam-example"
systemctl -q is-enabled vault-sync@sam-example || fail "vault-sync@sam-example not turned on"
# An old launcher in their home that hid the app menu entry is put aside.
as_root install -d -o sam-example ~sam-example/.local/share/applications
printf '[Desktop Entry]\nExec=/home/sam-example/.local/bin/vault-gui\n' |
    as_root tee ~sam-example/.local/share/applications/dev.passwordvault.app.desktop >/dev/null
as_root vault-setup-user refresh
test ! -e ~sam-example/.local/share/applications/dev.passwordvault.app.desktop || fail "old launcher left in place"
as_root test -f ~sam-example/.local/share/vault/replaced/dev.passwordvault.app.desktop || fail "old launcher not kept aside"

# Removing the package stops every instance, keeps the vaults and removes
# everything else.
as_root apt-get remove -y secret-vault
! systemctl -q is-active "vaultd@$me" || fail "vaultd@$me still running after removal"
test -d "/var/lib/vault/$me" || fail "the vault folder went with the package"
test ! -f "$policy" || fail "policy left behind"
! getent passwd "vault-$me" >/dev/null || fail "account vault-$me left behind"
! getent group vault >/dev/null || fail "group vault left behind"
test ! -e /etc/systemd/system/vaultd@.service.d || fail "unit drop-ins left behind"
echo "OK: system service set up per person, older leftovers moved, and removed cleanly."
