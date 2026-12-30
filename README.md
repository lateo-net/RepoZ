# RepoZ

![Logo RepoZ](logo.png)

Magasin de binaires autogéré pour réseaux air-gap.  
Alternative légère à Nexus Repository / JFrog Artifactory, orientée stockage local et fédération simple.

**Maturité :** prêt pour un premier déploiement de test ou de laboratoire. Pas encore destiné à la production.

## Fonctionnalités principales

- Dépôts : RAW, RPM, DEB, conda, pip, cargo, npm, nuget, s3 (extensible)
- Authentification SSO Kerberos via reverse proxy + sssd (headers)
- ACL fines par dépôt
- Analyse antivirus (ClamAV) et vulnérabilités (listes CVE + Trivy)
- Fédération légère entre instances (catalogue global, spécialisation, réplication optionnelle, journal d'audit consultable depuis n'importe quelle instance)
- Gestion complète depuis l’interface web
- Prise en compte des fichiers déposés manuellement sur le filesystem

## État actuel

Cette version couvre le socle décrit dans l'architecture :

- configuration JSON et variables d'environnement ;
- métadonnées SQLite ou PostgreSQL ;
- comptes locaux, session signée, jetons d'API, en-têtes SSO Kerberos ;
- ACL par dépôt (lecture, écriture, administration) ;
- dépôt de fichiers (RAW, et les autres types stockés de la même façon) ;
- index pip (PEP 503), Debian, conda (`repodata.json`, métadonnées `.tar.bz2` et `.conda`), RPM via `createrepo_c` ;
- registres npm, cargo (index sparse) et NuGet (flat container, recherche et enregistrement), servis à la demande ;
- interface web, catalogue et API REST ;
- échange entre instances : catalogue, transfert selon la spécialisation, réplication en tirant les fichiers, y compris à la demande et après notification d'un pair, et consultation à la demande du journal d'audit de chaque instance ;
- analyse ClamAV optionnelle, détections signalées à l'administration, routines de maintenance en arrière-plan avec suivi et planification, corbeille et purge, relance groupée des analyses, export et import des métadonnées ;
- import local de listes OSV, NVD, GitHub Advisory ou simples, reprises ensuite par les pairs, et rapprochement avec les paquets pip, Debian, RPM, npm, conda, cargo et NuGet selon l’ordre de versions de chaque écosystème ;
- Trivy hors-ligne si le binaire et un cache déposé par l'administrateur sont présents, avec un résultat par dépôt et par fichier ;
- index Debian signés lorsque `signing.gpg_key` est configuré ;
- paquet RPM de déploiement (`make rpm`).

L'API S3 est servie en mode chemin sous `/s3` (liste, lecture, écriture, copie, suppression, plages d'octets et envoi multipart). `s3.virtual_host` accepte aussi `compartiment.<virtual_host>`. Les échanges entre instances se font en HTTPS.

## Démarrage rapide (développement)

```bash
export REPOZ_CONFIG=./config.example.json
export REPOZ_BOOTSTRAP_PASSWORD='change-moi-123'
go run ./cmd/repoz
```

Puis ouvrir http://127.0.0.1:8080 et se connecter avec `admin` / le mot de passe choisi. Sans mot de passe configuré, RepoZ en génère un et l'écrit dans `data_dir/bootstrap-password` (mode 0600).

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Installation](docs/INSTALL.md)
- [Guide utilisateur](docs/USER-GUIDE.md)
- [Guide administrateur](docs/ADMIN-GUIDE.md)
- [TODO](docs/TODO.md)

## Build

```bash
make build
make test
```
