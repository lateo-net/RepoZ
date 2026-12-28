# Architecture de RepoZ

**RepoZ** est un magasin de binaires autogéré, conçu pour les réseaux air-gap.  
Il sert de complément aux clones de dépôts Internet gérés par les administrateurs : les utilisateurs et les admins peuvent y déposer eux-mêmes des paquets, bibliothèques et artefacts binaires.

Il ne reproduit **pas** les fonctionnalités de proxy/cache d’Internet de Nexus ou Artifactory.

## 1. Objectifs et non-objectifs

### Objectifs
- Installation simple sur RHEL 10+ / AlmaLinux / Rocky (systemd, utilisateur dédié, filesystem).
- Authentification SSO Kerberos / Active Directory en s’appuyant sur sssd (déjà présent sur les serveurs).
- Gestion entièrement via interface web (création de dépôts, ACL, utilisateurs, tokens).
- Privilèges fins par dépôt (lecture / écriture / administration).
- Types de dépôts : RAW, RPM, DEB, conda, pip, cargo, npm, nuget, s3 (extensible).
- Restriction d’accès par dépôt (utilisateur/mot de passe, token).
- Code en Go, priorité absolue à la bibliothèque standard.
- Documentation maintenue (README, INSTALL, USER-GUIDE, ADMIN-GUIDE).
- Toutes les fonctions importantes commentées.
- Support des instances de taille importante (métadonnées > 100k objets).
- Possibilité d’instances multiples sur le même LAN avec communication inter-serveurs.

### Non-objectifs
- Proxy / cache des dépôts Internet.
- Haute disponibilité multi-nœuds active-active avec consensus distribué fort (v1 = single node ou réplication simple).
- Recherche full-text avancée ou analytics.
- Support des formats propriétaires complexes nécessitant des parsers lourds (on privilégie le stockage + génération d’index standards).

## 2. Vue d’ensemble

```
┌──────────────────┐     ┌───────────────────────┐     ┌─────────────────┐
│   Utilisateurs  │────▶│  Reverse Proxy       │────▶│   RepoZ (Go)    │
│   (navigateur,  │     │  (nginx/httpd +      │     │                 │
│    clients pkg) │     │   GSSAPI/Kerberos)   │     │  - API / UI     │
└──────────────────┘     └───────────────────────┘     │  - AuthN/AuthZ  │
                                                     │  - Storage      │
                                                     └────────┬────────┘
                                                              │
                                                     ┌────────▼────────┐
                                                     │  Filesystem     │
                                                     │  + SQLite ou    │
                                                     │  PostgreSQL     │
                                                     │  (métadonnées)  │
                                                     └──────────────────┘

Plusieurs instances RepoZ sur le même LAN peuvent communiquer
(via API interne sécurisée) pour découverte, statut et réplication.
```

- **Reverse proxy** (recommandé en production) : gère Kerberos/GSSAPI via sssd et injecte les headers `X-Remote-User` / `X-Remote-Groups`.
- **RepoZ** : application Go single-binary, écoute en HTTP (ou HTTPS local).
- **Stockage** : artefacts sur filesystem, métadonnées dans SQLite (défaut) ou PostgreSQL (grandes instances).

[... contenu complet tronqué pour la brièveté dans cet exemple, mais en réalité je vais le pousser en entier via un autre moyen si nécessaire]
