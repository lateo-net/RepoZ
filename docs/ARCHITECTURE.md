# Architecture de RepoZ

![Logo RepoZ](logo.png)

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
┌─────────────────┐     ┌──────────────────────┐     ┌─────────────────┐
│   Utilisateurs  │────▶│  Reverse Proxy       │────▶│   RepoZ (Go)    │
│   (navigateur,  │     │  (nginx/httpd +      │     │                 │
│    clients pkg) │     │   GSSAPI/Kerberos)   │     │  - API / UI     │
└─────────────────┘     └──────────────────────┘     │  - AuthN/AuthZ  │
                                                     │  - Storage      │
                                                     └────────┬────────┘
                                                              │
                                                     ┌────────▼────────┐
                                                     │  Filesystem     │
                                                     │  + SQLite ou    │
                                                     │  PostgreSQL     │
                                                     │  (métadonnées)  │
                                                     └─────────────────┘

Plusieurs instances RepoZ sur le même LAN peuvent communiquer
(via API interne sécurisée) pour découverte, statut et réplication.
```

- **Reverse proxy** (recommandé en production) : gère Kerberos/GSSAPI via sssd et injecte les headers `X-Remote-User` / `X-Remote-Groups`.
- **RepoZ** : application Go single-binary, écoute en HTTP (ou HTTPS local).
- **Stockage** : artefacts sur filesystem, métadonnées dans SQLite (défaut) ou PostgreSQL (grandes instances).

## 3. Choix techniques

| Domaine              | Choix                                      | Justification                                      | Dépendance externe ? |
|----------------------|--------------------------------------------|----------------------------------------------------|----------------------|
| Langage              | Go 1.22+                                   | Performance, single binary, air-gap friendly       | Non                  |
| Serveur HTTP         | `net/http` + `html/template`               | Stdlib pure                                        | Non                  |
| Configuration        | Fichier JSON (ou YAML optionnel) + env     | Stdlib ; groupes AD, peers, DB, etc.               | Non (JSON)           |
| Métadonnées          | Abstraction DB + SQLite (`modernc.org/sqlite`) ou PostgreSQL (`jackc/pgx` pure Go ou `database/sql` + driver) | SQLite pour petit/moyen ; PostgreSQL > ~100k objets | Oui (pure Go)        |
| Artefacts            | Filesystem simple                          | Robustesse air-gap, backup trivial                 | Non                  |
| Sessions / cookies   | HMAC signé (`crypto/hmac`, `crypto/sha256`)| Stdlib                                             | Non                  |
| Mots de passe locaux | `golang.org/x/crypto/bcrypt`               | Standard de facto, quasi-stdlib                    | Oui (x/crypto)       |
| Paquets conda `.conda` | `github.com/klauspost/compress/zstd`     | Le membre `info-*.tar.zst` n’est pas dans la stdlib | Oui (pure Go)        |
| Kerberos / SSO       | Délégation au reverse proxy + headers      | Évite CGO / libgssapi, s’appuie sur sssd           | Non (dans l’app)     |
| Logging              | `log/slog` (Go 1.21+)                      | Stdlib                                             | Non                  |
| Tokens d’API         | Tokens opaques stockés hashés              | Stdlib                                             | Non                  |
| Communication inter-instances | API HTTP interne + liste de peers statique (ou mDNS optionnel) | Simple, air-gap, stdlib `net/http` client          | Non                  |

**Décision clé** : l’authentification Kerberos est déléguée au reverse proxy (nginx + `ngx_http_auth_spnego_module` ou Apache + mod_auth_gssapi).  
RepoZ fait confiance aux headers (configurable, désactivable). Cela reste 100 % compatible air-gap et n’ajoute aucune dépendance CGO.

Alternative pure-Go possible plus tard (via `gokrb5`), mais non prioritaire.

**Base de données** : couche d’abstraction (`Repository` interface) permettant de basculer SQLite ↔ PostgreSQL via la configuration. Les migrations sont versionnées.

## 4. Configuration

Fichier principal : `/etc/repoz/config.json` (ou chemin configurable).

Exemple de valeurs utiles :

```json
{
  "listen": ":8080",
  "data_dir": "/var/lib/repoz",
  "db": {
    "driver": "sqlite",          // ou "postgres"
    "dsn": "file:/var/lib/repoz/meta.db?_pragma=foreign_keys(1)"
    // pour postgres : "postgres://user:pass@localhost/repoz?sslmode=disable"
  },
  "auth": {
    "trust_headers": true,
    "header_user": "X-Remote-User",
    "header_groups": "X-Remote-Groups",
    "ad_admin_groups": ["repoz-admins", "Domain Admins"],
    "ad_user_groups": ["repoz-users", "Domain Users"],
    "auto_provision": true
  },
  "peers": [
    {"name": "repoz-02", "url": "https://repoz-02.lan:8443"}
  ],
  "specializations": {
    "pip": ["repoz-pip.lan"],
    "rpm": ["repoz-rpm-01", "repoz-rpm-02"],
    "raw": ["*"]
  },
  "replication": {
    "enabled": false,
    "interval": "15m"
  }
}
```

Les groupes AD listés déterminent automatiquement le rôle global (admin vs utilisateur simple) lors de l’auto-provisioning. Les ACL fines par dépôt restent gérées dans l’UI / la base.

## 5. Modèle de données

### Tables principales (identiques SQLite / PostgreSQL)

- `users` : id, username, display_name, is_admin, source (local|ad), password_hash (nullable), created_at
- `groups` : id, name, source
- `user_groups` : user_id, group_id
- `repositories` : id, name, type (raw|rpm|deb|conda|pip|cargo|npm|nuget|s3), description, is_public, created_by, created_at
- `permissions` : id, repository_id, principal_type (user|group), principal_name, role (read|write|admin)
- `artifacts` : id, repository_id, path, filename, size, sha256, uploader, uploaded_at, metadata (JSON)
- `tokens` : id, user_id, name, token_hash, repository_id (nullable = global), expires_at, created_at
- `peers` / `replication_status` (optionnel, pour le suivi multi-instances)

Les ACL sont évaluées à chaque requête :  
un utilisateur a le droit le plus élevé parmi ses permissions directes et celles de ses groupes.

## 6. Gestion des dépôts et artefacts

Interface interne :

```go
type RepositoryHandler interface {
    Type() string
    // Upload, Download, List, Delete, GenerateIndex, ValidatePath...
}
```

- **RAW** : stockage brut, aucun traitement.
- **RPM / DEB / conda / pip / npm / etc.** : 
  - Stockage des fichiers binaires.
  - Génération (ou upload manuel) des fichiers d’index attendus par les clients (`repodata/`, `Packages.gz`, `simple/`, etc.).
  - Pour la v1 : upload des index par les admins/utilisateurs autorisés + helpers de génération simples quand c’est trivial.
- **s3** : interface compatible S3 (API minimale) pointant vers le même stockage filesystem (utile pour certains outils).

Layout filesystem recommandé :

```
/var/lib/repoz/
├── data/                    # artefacts
│   └── <repo_name>/
│       └── <path>/<file>
└── meta.db                  # uniquement si driver=sqlite
```

## 7. Authentification et autorisation

1. **SSO Kerberos (recommandé)**  
   Reverse proxy authentifie → headers `X-Remote-User`, `X-Remote-Groups`.  
   RepoZ crée l’utilisateur à la volée s’il n’existe pas (auto-provisioning).  
   Les groupes listés dans la config (`ad_admin_groups` / `ad_user_groups`) déterminent `is_admin`.

2. **Comptes locaux**  
   Fallback pour les admins bootstrap ou environnements sans AD.  
   Mot de passe bcrypt.

3. **Tokens**  
   Tokens d’API (Bearer) pour scripts, CI, clients non-interactifs.  
   Scope possible par dépôt.

4. **Autorisation**  
   Middleware qui charge l’identité puis vérifie les permissions sur le dépôt ciblé.  
   Rôles : `read`, `write`, `admin` (admin de dépôt = peut gérer les ACL de ce dépôt).

## 8. Instances multiples sur le même LAN (fédération légère)

Stratégie volontairement simple et pragmatique (pas de Raft/etcd).  
La réplication reste **strictement optionnelle**. Chaque instance peut fonctionner de façon totalement autonome.

### Découverte et communication
- Liste statique de pairs dans la configuration (`peers`).
- (Optionnel plus tard) découverte mDNS / Avahi sur le LAN.
- **Tous les serveurs disposent d’un certificat SSL signé par la CA de l’organisme / du LAN** (autorité de certification interne déjà déployée, pas de certificats auto-signés).
- Communication inter-instances exclusivement en HTTPS (jamais en clair).
- Authentification légère des pairs : 
  - vérification que le certificat est signé par la CA de l’organisme (trust store configuré sur chaque instance),
  - header `X-RepoZ-Secret` partagé en plus (optionnel).
- Pas de mTLS obligatoire ni de mécanismes cryptographiques lourds : on privilégie les performances et la robustesse. La CA de l’organisme + HTTPS suffit pour le contexte air-gap LAN.

### Spécialisation des instances
Chaque instance peut être déclarée compétente pour certains types de dépôts ou motifs de fichiers :

```json
"specializations": {
  "pip":   ["repoz-pip.lan"],
  "conda": ["repoz-conda.lan"],
  "rpm":   ["repoz-rpm-01", "repoz-rpm-02"],
  "deb":   ["repoz-deb.lan"],
  "npm":   ["repoz-js.lan"],
  "raw":   ["*"]
}
```

- `*` signifie « n’importe quelle instance » (comportement par défaut).
- À l’upload, l’instance qui reçoit la requête examine le type de dépôt (ou l’extension / le content-type).  
  Si elle n’est pas dans la liste des instances spécialisées, elle **transfère** le fichier et les métadonnées vers une instance compétente, puis répond au client avec l’emplacement final.
- Au téléchargement, n’importe quelle instance peut répondre : elle sert localement si elle possède l’artefact, sinon elle redirige (HTTP 302) ou proxifie vers l’instance propriétaire.
- Si l’instance spécialisée est indisponible : comportement configurable (refus, stockage local temporaire + marquage pour transfert ultérieur, ou fallback).

### Vue unifiée (catalogue global)
N’importe quelle instance peut présenter l’ensemble des artefacts de toutes les instances :
- Endpoint interne `/internal/catalog` qui agrège les métadonnées des pairs.
- Cache local avec TTL court pour limiter le trafic.
- L’UI et l’API publique exposent cette vue unifiée (filtrée selon les droits de l’utilisateur).
- L’utilisateur voit donc tous les paquets disponibles, même s’ils sont physiquement stockés sur une autre instance.

### Réplication (optionnelle)
Quand elle est activée (`replication.enabled: true`) :
- Mode pull : une instance peut demander un artefact manquant à un pair.
- Mode sync planifié : réplication périodique de dépôts ou d’artefacts sélectionnés.
- Résolution de conflits : last-write-wins sur le sha256 + timestamp, ou rejet + alerte admin.
- La réplication est indépendante de la spécialisation : on peut spécialiser *et* répliquer, ou seulement spécialiser.

### Autres fonctionnalités inter-serveurs
1. **Health / statut** : `/internal/health` et `/internal/status`.
2. **Échange de métadonnées** : base du catalogue global et de la réplication.
3. **Notification légère** : un pair peut signaler qu’un nouvel artefact est disponible, ou qu’une liste de vulnérabilités a été importée ou supprimée.
4. **Listes de vulnérabilités** : chaque instance reprend les listes plus récentes des pairs, avec la date d’import d’origine. Une suppression est mémorisée pour ne pas être annulée par un pair en retard. Ce suivi ne dépend pas de `replication.enabled`.
5. **Journal d’audit** : chaque instance conserve son journal. L’administration lit à la demande les entrées récentes des pairs (`GET /internal/audit`) et affiche le nom de l’instance. Ces entrées ne sont pas recopiées dans la base locale. Un pair injoignable est signalé.
6. **Pas de consensus distribué fort** : chaque instance reste autonome. La fédération est best-effort.

Ces mécanismes permettent :
- une vue unique pour les utilisateurs,
- une répartition intelligente du stockage selon le type d’artefact,
- des miroirs optionnels,
- de survivre à la perte d’une instance,
- sans complexifier excessivement le déploiement air-gap.

## 9. Analyse de sécurité des artefacts

### Antivirus (ClamAV)
- Par défaut, tout artefact uploadé par un utilisateur est soumis à une analyse antivirus via ClamAV (clamd ou clamscan) installé sur le serveur.
- L’analyse est **configurable par dépôt** : un administrateur peut la désactiver pour un dépôt donné (via l’interface web).
- Comportement en cas de détection : rejet de l’upload + journalisation + notification admin (configurable).
- L’appel à ClamAV se fait de préférence via le socket Unix de clamd (performant) ou en sous-processus.
- Timeout et taille maximale d’analyse configurables.

### Gestion des vulnérabilités (CVE + Trivy)
- **Injection de listes de CVE** : l’administrateur peut importer des listes de vulnérabilités (formats CVE JSON, OSV, ou simples listes) directement depuis l’interface web. Ces listes sont stockées localement, puis reprises par les pairs déclarés.
- **Intégration Trivy** :
  - Possibilité d’exécuter Trivy (binaire présent sur le serveur ou embarqué) sur les artefacts ou les dépôts.
  - L’administrateur peut mettre à jour les définitions/bases de vulnérabilités de Trivy depuis l’interface (upload d’un bundle de définitions, puisque air-gap).
  - Résultats stockés et consultables dans l’UI (par artefact ou par dépôt).
- Les deux mécanismes (listes CVE injectées + Trivy) sont complémentaires et restent entièrement locaux (aucune connexion sortante).

### Paramétrage
- Options globales et par dépôt dans la configuration et dans la base.
- Toutes les actions (activation/désactivation, import de définitions, résultats d’analyse) sont journalisées.

### Sources fiables pour les listes de CVE et bases de vulnérabilités
(à télécharger depuis un poste connecté puis injecter dans RepoZ) :

- **NVD (NIST)** : flux JSON officiels  
  https://nvd.nist.gov/vuln/data-feeds  
  (fichiers `nvdcve-1.1-*.json.gz`)

- **OSV (Open Source Vulnerabilities – Google)** :  
  https://osv.dev/  
  Export complet ou par écosystème : https://osv-vulnerabilities.storage.googleapis.com/

- **GitHub Advisory Database** :  
  https://github.com/advisories  
  (export ou clone du dépôt)

- **Trivy DB** (bases utilisées par Trivy) :  
  https://github.com/aquasecurity/trivy-db  
  Releases et bundles téléchargeables.  
  Documentation de mise à jour offline : https://aquasecurity.github.io/trivy/

- **OSV + Trivy** sont particulièrement adaptés car conçus pour un usage offline / air-gap.

## 10. Maintenance et cohérence du filesystem

### Routines de maintenance
L’administrateur peut déclencher et planifier des routines depuis l’interface web :
- Recalcul des checksums (SHA-256) de tous les artefacts
- Nettoyage des métadonnées orphelines
- Régénération des index de dépôts (repodata, Packages, simple index, etc.)
- Vérification d’intégrité (présence des fichiers vs métadonnées)
- Purge des artefacts marqués comme supprimés
- Relance d’analyses antivirus / Trivy sur un dépôt ou l’ensemble
- Export / import de configuration et de métadonnées

Ces routines sont exécutées en arrière-plan, avec suivi de progression et journalisation dans l’UI.

### Prise en compte des ajouts manuels sur le filesystem
Comme le stockage est un filesystem classique, un administrateur peut déposer des fichiers directement dans `/var/lib/repoz/data/<repo>/...` (via SSH, par exemple).

RepoZ doit les détecter et les intégrer :
- **Scan périodique** (configurable) du répertoire de données.
- **Déclenchement manuel** depuis l’interface admin (« Rescanner le filesystem »).
- Lors du scan :
  - Nouveau fichier → création de l’entrée métadonnées (chemin, taille, SHA-256, date).
  - Fichier modifié → mise à jour des métadonnées.
  - Fichier disparu → marquage ou suppression de l’entrée (selon politique).
- Les fichiers ainsi découverts sont soumis aux mêmes règles (antivirus si activé, spécialisation, etc.).
- Un marqueur ou une convention (ex. fichier `.repoz-ignore`) permet d’exclure certains chemins.

Cette approche garantit que le filesystem reste la source de vérité pour les binaires, tandis que la base ne contient que les métadonnées.

- UI serveur (templates Go) : 
  - Dashboard
  - Liste des dépôts (filtrée selon droits)
  - Page dépôt (upload, liste, suppression, génération d’index, statut d’analyse antivirus/vulnérabilités)
  - Administration (utilisateurs, groupes, ACL, configuration, tokens, pairs, 
    **import de listes CVE/vulnérabilités**, **mise à jour des définitions Trivy**, 
    activation/désactivation de l’analyse antivirus par dépôt)
- API REST interne (même handlers que l’UI) pour les clients et l’automatisation.
- Endpoints internes réservés aux pairs (`/internal/...`).
- Toutes les actions importantes sont journalisées.

## 11. Interface web et API

- UI serveur (templates Go) : 
  - Dashboard
  - Liste des dépôts (filtrée selon droits)
  - Page dépôt (upload, liste, suppression, génération d’index, statut d’analyse antivirus/vulnérabilités)
  - Administration (utilisateurs, groupes, ACL, configuration, tokens, pairs, 
    **import de listes CVE/vulnérabilités**, **mise à jour des définitions Trivy**, 
    activation/désactivation de l’analyse antivirus par dépôt,
    **routines de maintenance**, **rescan du filesystem**)
- API REST interne (même handlers que l’UI) pour les clients et l’automatisation.
- Endpoints internes réservés aux pairs (`/internal/...`).
- Toutes les actions importantes sont journalisées.

## 12. Déploiement (RHEL 10+)

- Binaire unique `repoz`.
- Unité systemd.
- Utilisateur système `repoz`.
- Répertoires `/etc/repoz/`, `/var/lib/repoz/`, `/var/log/repoz/`.
- Reverse proxy (nginx ou httpd) en frontal pour Kerberos + TLS.
- Installation documentée dans `INSTALL.md` (paquet RPM optionnel plus tard).
- Pour PostgreSQL : le serveur PostgreSQL peut être local ou distant (toujours dans le réseau air-gap).

## 13. Sécurité (air-gap)

- Aucune connexion sortante vers Internet.
- Headers d’authentification configurables et désactivables.
- Tokens hashés (SHA-256).
- Sessions signées + expiration.
- Validation stricte des chemins (pas de path traversal).
- Permissions filesystem restrictives.
- Audit log des actions sensibles (création dépôt, changement ACL, suppression).
- Communication inter-instances exclusivement en HTTPS (certificats signés par la CA de l’organisme / du LAN).
- Authentification des pairs légère (confiance dans la CA de l’organisme + secret optionnel).
- Secrets (DSN, shared_secret éventuel) protégés (permissions 0600, ou variables d’environnement).

## 14. Extensibilité

- Nouveau type de dépôt = nouvel implémenteur de `RepositoryHandler` + enregistrement.
- Les formats complexes peuvent commencer en mode RAW + documentation de génération d’index externe.
- Plugins non prévus en v1 (simplicité air-gap).
- Couche DB abstraite → facile d’ajouter d’autres backends plus tard.

## 15. État d’implémentation

Le socle décrit ci-dessus est en place : configuration JSON, SQLite ou PostgreSQL, authentification locale et SSO par en-têtes, ACL, dépôts, index de paquets, analyses locales, maintenance et fédération HTTPS.

Les tâches restantes et les améliorations sont listées dans `docs/TODO.md`. La découverte mDNS reste une amélioration optionnelle.

---

*Document d’architecture — à faire évoluer avec le projet.*
