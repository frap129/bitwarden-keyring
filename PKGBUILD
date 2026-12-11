# Maintainer: Joe Maples <joe@maples.dev>
pkgname=bitwarden-keyring
pkgver=0.8.0
pkgrel=1
pkgdesc="A D-Bus service implementing the Secret Service API using Bitwarden as the backend"
arch=('x86_64' 'aarch64')
url="https://github.com/joe/bitwarden-keyring"
license=('MIT')
depends=('bitwarden-cli')
makedepends=('go')
optdepends=(
    'zenity: GTK password prompt'
    'kdialog: KDE password prompt'
    'rofi: password prompt for tiling WMs'
    'noctalia-shell: Native panel-based password prompts'
)
provides=('org.freedesktop.secrets' 'secret-service')
conflicts=('gnome-keyring')
backup=()
source=()
sha256sums=()

build() {
    cd "$srcdir/.."
    export CGO_CPPFLAGS="${CPPFLAGS}"
    export CGO_CFLAGS="${CFLAGS}"
    export CGO_CXXFLAGS="${CXXFLAGS}"
    export CGO_LDFLAGS="${LDFLAGS}"
    export GOFLAGS="-buildmode=pie -mod=readonly -modcacherw"

    go build -trimpath -o "$pkgname" -ldflags "-linkmode=external -X main.version=${pkgver}" ./cmd/bitwarden-keyring
}

check() {
    cd "$srcdir/.."
    # Not ./...: this in-place PKGBUILD leaves makepkg's $pkgdir (pkg/, mode 0111
    # during build/check) inside the source tree, and go would try to walk it.
    go test ./cmd/... ./internal/...
}

package() {
    cd "$srcdir/.."

    # Install binary
    install -Dm755 "$pkgname" "$pkgdir/usr/bin/$pkgname"

    # Install D-Bus service file for activation
    install -Dm644 dist/org.freedesktop.secrets.service \
        "$pkgdir/usr/share/dbus-1/services/org.freedesktop.secrets.service"

    # Install systemd user service
    install -Dm644 dist/bitwarden-keyring.service \
        "$pkgdir/usr/lib/systemd/user/bitwarden-keyring.service"

    install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"

    # Install README
    install -Dm644 README.md "$pkgdir/usr/share/doc/$pkgname/README.md"
}
