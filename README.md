# RepoZ

Magasin de binaires autogéré pour réseaux air-gap.  
Alternative légère à Nexus Repository / JFrog Artifactory, orientée stockage local et fédération simple.

## Fonctionnalités principales

- Dépôts : RAW, RPM, DEB, conda, pip, cargo, npm, nuget, s3 (extensible)
- Authentification SSO Kerberos via reverse proxy + sssd (headers)
- ACL fines par dépôt
- Analyse antivirus (ClamAV) et vulnérabilités (listes CVE + Trivy)
- Fédération légère entre instances (catalogue global, spécialisation, réplication optionnelle)
- Gestion complète depuis l’interface web
- Prise en compte des fichiers déposés manuellement sur le filesystem

## Démarrage rapide (développement)

```bash
# Avec la config d'exemple
export REPOZ_CONFIG=./config.example.json
go run ./cmd/repoz
```

Puis ouvrir http://localhost:8080

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Guide administrateur](docs/ADMIN-GUIDE.md)
- INSTALL.md et USER-GUIDE.md à venir

## Build

```bash
go build -o repoz ./cmd/repoz
```
