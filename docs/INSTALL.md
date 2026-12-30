# Installation de RepoZ

![Logo RepoZ](logo.png)

RepoZ s'installe comme un binaire unique derrière un reverse proxy (nginx ou httpd) sur RHEL 10, AlmaLinux ou Rocky. Le proxy gère TLS et Kerberos ; RepoZ ne parle qu'HTTP en local, sauf si `tls` est renseigné dans la configuration.

## Prérequis

- Go 1.26 ou plus récent pour compiler (le binaire produit n'a pas besoin de Go).
- Un répertoire de données local, par exemple `/var/lib/repoz`.
- Optionnel : PostgreSQL pour les instances au-delà d'environ 100 000 objets.
- Optionnel : `clamd` (ClamAV) pour l'analyse antivirus des dépôts.
- Optionnel : le binaire `trivy` (ou `trivy.binary` / `REPOZ_TRIVY_BIN`). Les définitions se déposent dans l'interface et restent dans `data_dir/trivy-cache` ; RepoZ ne les télécharge pas.
- Optionnel : `s3.access_key` et `s3.secret_key` (`REPOZ_S3_ACCESS_KEY`, `REPOZ_S3_SECRET_KEY`) pour l'API S3. `s3.user` (`REPOZ_S3_USER`) est le compte dont les droits s'appliquent, `admin` par défaut.

## Compilation

```bash
go build -o repoz ./cmd/repoz
sudo install -m 0755 repoz /usr/local/bin/repoz
```

## Compte et répertoires

```bash
sudo useradd --system --home-dir /var/lib/repoz --shell /sbin/nologin repoz
sudo install -d -o repoz -g repoz -m 0750 /etc/repoz /var/lib/repoz /var/lib/repoz/data /var/log/repoz
sudo install -m 0640 -o root -g repoz config.example.json /etc/repoz/config.json
```

Adaptez `/etc/repoz/config.json` :

- `data_dir` : `/var/lib/repoz` (les exports d’administration sont écrits dans `data_dir/exports`)
- `db.dsn` : `file:/var/lib/repoz/meta.db?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)`
- `bootstrap.password` : mot de passe du premier administrateur, ou variable `REPOZ_BOOTSTRAP_PASSWORD`
- `auth.trust_headers` : `true` uniquement derrière le reverse proxy
- `s3.virtual_host` : suffixe DNS optionnel pour lire `compartiment.<virtual_host>/clé`

Le secret de session est créé dans `/var/lib/repoz/session.key` (mode 0600) s'il n'est pas fourni par `session_secret` ou `REPOZ_SESSION_SECRET`.

## Paquet RPM

```bash
make rpm
sudo rpm -U rpmbuild/RPMS/x86_64/repoz-*.rpm
```

Le paquet installe `/usr/local/bin/repoz`, l'unité systemd, et `/etc/repoz/config.json` s'il n'existe pas encore.

## Service systemd

```bash
sudo install -m 0644 deploy/repoz.service /etc/systemd/system/repoz.service
sudo systemctl daemon-reload
sudo systemctl enable --now repoz
```

Avec `ProtectSystem=strict`, l'unité autorise l'écriture dans `/var/lib/repoz` et `/var/log/repoz`, ainsi que l'accès aux sockets `/run/clamd.scan`, `/run/clamav` et `/var/run/clamav`. Le compte `repoz` doit pouvoir ouvrir le socket de `clamd`. Un import de configuration qui ne peut pas réécrire `/etc/repoz/config.json` écrit `data_dir/config.imported.json`.

Au premier démarrage, s'il n'existe aucun compte et qu'aucun mot de passe n'est configuré, RepoZ en génère un et l'écrit dans `data_dir/bootstrap-password` (mode 0600). Changez-le ensuite dans **Compte**.

## Reverse proxy et Kerberos

Le proxy authentifie via GSSAPI/sssd et transmet l'identité. Exemple nginx (le module SPNEGO doit déjà être installé) :

```nginx
location / {
    auth_gss on;
    auth_gss_realm EXEMPLE.LAN;
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header X-Remote-User $remote_user;
    proxy_set_header X-Remote-Groups $http_x_remote_groups;
}
```

Les groupes AD viennent en général d'un en-tête injecté par le proxy ou par un script qui interroge sssd. RepoZ les lit dans `auth.header_groups` (défaut `X-Remote-Groups`), séparés par une virgule, un point-virgule ou une barre verticale.

`ad_admin_groups` donne le rôle administrateur global. `ad_user_groups` autorise la connexion. Un principal Kerberos `alice@EXEMPLE.LAN` est enregistré sous le nom `alice`.

N'activez `auth.trust_headers` que si RepoZ n'est pas joignable directement depuis le réseau. Les en-têtes ne sont acceptés que depuis la boucle locale, ou depuis une adresse listée dans `auth.trusted_proxies`. `ad_user_groups` doit contenir au moins un groupe : une liste vide refuse la connexion SSO.

Si `bootstrap.password` est vide, le mot de passe initial est écrit dans `data_dir/bootstrap-password` (mode 0600), pas dans les journaux. Un compte local le change ensuite dans **Compte**.

## Plusieurs instances

Donnez à chaque serveur la liste des autres dans `peers`. Chaque URL de pair doit être en HTTPS ; une URL `http://` est refusée au démarrage. Le certificat du pair doit être signé par la CA du réseau. Si `internal.ca_file` est renseigné, seule cette CA est acceptée pour joindre les pairs. `internal.shared_secret` (ou `REPOZ_SHARED_SECRET`) est facultatif : s'il est renseigné, les appels internes exigent `X-RepoZ-Secret` ; sinon, ils exigent HTTPS. Le nom `name` doit correspondre aux entrées de `specializations`, et aussi au nom sous lequel les autres instances déclarent ce pair : la notification `POST /internal/notify` identifie l'émetteur par ce nom.

Pour signer les index Debian, renseignez `signing.gpg_home` et `signing.gpg_key`. Le trousseau doit déjà contenir la clé privée, sans phrase secrète, et `gpg` doit être installé.

`replication.enabled` autorise la copie périodique et le tirage d'un fichier absent au moment du téléchargement. Les listes de vulnérabilités sont reprises entre pairs dès que `peers` est renseigné, même si la réplication d'artefacts est coupée. Le journal d'audit de chaque pair est lu à l'ouverture de l'administration, sans copie locale. `maintenance.interval` planifie une vérification d'intégrité ; `off` la laisse manuelle. `antivirus.notify_admin` affiche les détections récentes dans l'administration.

## PostgreSQL

```json
"db": {
  "driver": "postgres",
  "dsn": "postgres://repoz:secret@127.0.0.1/repoz?sslmode=disable"
}
```

Le schéma est créé au démarrage. Le DSN peut aussi être fourni par `REPOZ_DB_DSN` pour éviter de le laisser dans un fichier trop ouvert (permissions recommandées : 0640, groupe `repoz`).

## Développement

```bash
export REPOZ_CONFIG=./config.example.json
export REPOZ_BOOTSTRAP_PASSWORD='change-moi-123'
go run ./cmd/repoz
```

Interface : http://127.0.0.1:8080
