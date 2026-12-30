# TODO RepoZ

![Logo RepoZ](logo.png)

## Améliorations de la découverte

- Découverte mDNS / Avahi optionnelle sur le LAN, pour compléter la liste statique `peers`. Chaque instance doit déjà être installée, démarrée et joignable. Les rôles (`specializations`), le secret partagé et la CA restent configurés à la main.

## Index de paquets

- Signature GPG des index RPM.
- Lecture des membres `control` Debian compressés en xz ou zstd.

## API S3

- Accepter les modes de charge utile avec checksums trailer AWS.

## Sessions

- Magasin de révocation des sessions, pour invalider un cookie avant son expiration.

## Hors socle

- Kerberos intégré sans reverse proxy.
