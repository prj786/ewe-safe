# Maintainer: scubba
#
# ewe-safe — Safe, ewe's password manager (RFC-008): the daemon that holds the
# unlocked safe (ewe-safed), the CLI (ewe-safe) and the window (ewe-safe-app,
# native on libewe since 0.6.0-beta; the Tauri window is the tag
# `tauri-final`). The release workflow rewrites _tag/pkgver and attaches the
# built package for ewe-repo's publish.

pkgname=ewe-safe
# The git TAG and the pacman pkgver are different strings (a tag may carry
# -alpha/-beta, an Arch pkgver may not hold a hyphen; 0.1.0alpha sorts below
# 0.1.0 under vercmp). The archive is addressed by the TAG, so the source URL
# and the directory follow _tag, never pkgver.
_tag=v0.6.0-beta
pkgver=0.6.0beta
pkgrel=1
pkgdesc="ewe Safe — the password manager: one KeePass file in a place you choose, filled with Super+P"
arch=('x86_64' 'aarch64')
url="https://github.com/prj786/ewe-safe"
license=('MIT')
depends=(
  'gcc-libs'
  'glibc'
  'wayland'          # the window: winit opens Wayland and xkbcommon with dlopen
  'libxkbcommon'
  'wl-clipboard'     # copy: the daemon runs wl-copy, past the clipboard history
)
optdepends=(
  'ewe: the desktop — ewe-conf ([safe] settings), ewe-cloud (your Nextcloud), the Super+P picker (plugin ewe.passwords)'
  '1password-cli: import straight from the 1Password app (op)'
  'openssh: use the SSH keys in ewe Safe with ssh and git (ewe-safe ssh enable), sign Git commits with them'
  'git: sign Git commits with a key in ewe Safe (ewe-safe ssh sign-commits)'
  'kitty: the unlock prompt when the window is not installed'
)
# git: libewe (the window's toolkit) is a git dependency, pinned by rev in
# window/Cargo.lock
makedepends=('rust' 'cargo' 'git')
# check(): the SSH agent's tests drive OpenSSH's own ssh-add and ssh-keygen,
# the git helper's tests drive git
checkdepends=('openssh' 'git')
install=ewe-safe.install
# Arch's makepkg LTO breaks linking the `ring` crate's assembly (see Komble's
# PKGBUILD); Rust-level LTO stays on in Cargo.toml.
options=(!lto !debug)

source=("$pkgname-$pkgver.tar.gz::$url/archive/refs/tags/$_tag.tar.gz")
sha256sums=('SKIP')

build() {
  cd "$srcdir/$pkgname-${_tag#v}"
  # the daemon and the CLI (the root workspace)
  cargo build --release --locked
  # the window: its own Cargo project with its own lock. Always --release:
  # its profile is panic = "abort" (a panic never unwinds past a prompt's
  # answer: the process dies, the answer is no), fat LTO, stripped.
  cargo build --release --locked --manifest-path window/Cargo.toml
}

check() {
  cd "$srcdir/$pkgname-${_tag#v}"
  # the fidelity corpus is third-party files fetched by CI only; its tests
  # skip without it
  cargo test --release --locked
  # the window's tests need no display (the cage ones are #[ignore]d); the
  # daemon flows run a sandboxed ewe-safed, the root's debug build (built
  # here, locked, before the tests would build it). The builder's own SSH
  # agent must not answer the SSH tests.
  cargo build --locked -p ewe-safed
  env -u SSH_AUTH_SOCK cargo test --release --locked --manifest-path window/Cargo.toml
}

package() {
  cd "$srcdir/$pkgname-${_tag#v}"
  install -Dm755 target/release/ewe-safed "$pkgdir/usr/bin/ewe-safed"
  install -Dm755 target/release/ewe-safe "$pkgdir/usr/bin/ewe-safe"
  install -Dm755 window/target/release/ewe-safe-app "$pkgdir/usr/bin/ewe-safe-app"
  # Git's gpg.ssh.program when Safe signs commits (docs/GATE.md S25)
  install -Dm755 packaging/ewe-safe-ssh-sign "$pkgdir/usr/bin/ewe-safe-ssh-sign"

  install -Dm644 packaging/ewe-safe.socket "$pkgdir/usr/lib/systemd/user/ewe-safe.socket"
  install -Dm644 packaging/ewe-safe.service "$pkgdir/usr/lib/systemd/user/ewe-safe.service"

  install -Dm644 packaging/ewe-safe.desktop "$pkgdir/usr/share/applications/ewe-safe.desktop"
  for s in 32 64 128 256; do
    install -Dm644 "packaging/icons/${s}x${s}.png" \
      "$pkgdir/usr/share/icons/hicolor/${s}x${s}/apps/ewe-safe.png"
  done
  install -Dm644 packaging/ewe-safe.svg "$pkgdir/usr/share/icons/hicolor/scalable/apps/ewe-safe.svg"

  install -Dm644 docs/PROTOCOL.md "$pkgdir/usr/share/doc/$pkgname/PROTOCOL.md"
  install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
  install -Dm644 NOTICE "$pkgdir/usr/share/licenses/$pkgname/NOTICE"
}
