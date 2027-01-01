#!/bin/sh
# Construit ./sortie/TennoTransfert-x86_64.AppImage. Demande go et squashfs-tools.
set -eu
cd "$(dirname "$0")/.."
# Lanceur officiel, inclus dans le dépôt : github.com/AppImage/type2-runtime (licence MIT)
LANCEUR=paquets/runtime-x86_64
mkdir -p sortie
T=$(mktemp -d)
trap 'rm -r "${T:?}"' EXIT
D="$T/AppDir"
mkdir -p "$D/usr/bin" "$D/usr/share/doc/tennotransfert"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o "$D/usr/bin/tennotransfert" .
# Proposé aux destinataires sous Windows
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -H windowsgui" -o "$D/usr/bin/tennotransfert.exe" .
ln -s usr/bin/tennotransfert "$D/AppRun"
cp paquets/tennotransfert.desktop "$D/"
cp icone/tennotransfert.png "$D/"
ln -s tennotransfert.png "$D/.DirIcon"
cp paquets/copyright "$D/usr/share/doc/tennotransfert/"
chmod 755 "$D"
mksquashfs "$D" "$T/app.squashfs" -root-owned -noappend -comp zstd -Xcompression-level 19 -quiet -no-progress
cat "$LANCEUR" "$T/app.squashfs" > sortie/TennoTransfert-x86_64.AppImage
chmod +x sortie/TennoTransfert-x86_64.AppImage
ls -l sortie/TennoTransfert-x86_64.AppImage
