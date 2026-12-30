# Consignes pour les agents

RepoZ est un magasin de binaires autogéré pour réseaux air-gap. Il stocke des artefacts en local et ne sert pas de proxy ni de cache vers Internet. L’architecture de référence est `docs/ARCHITECTURE.md`. Les tâches encore ouvertes sont dans `docs/TODO.md`.

L’interface, la documentation et les commentaires sont en français.

Le logo de référence est `repoz_alpha.png`. L’interface et la documentation utilisent uniquement des déclinaisons de ce fichier (`logo.png`, `docs/logo.png`, `internal/web/static/logo.png`, `logo-mark.png`, `favicon.png` et `favicon.ico`), avec son fond transparent.

## Bibliothèque standard

Le recours à la bibliothèque standard est prioritaire.

- Écrire le code avec la bibliothèque standard dès qu’elle couvre le besoin : `net/http`, `html/template`, `log/slog`, `crypto/*`, `encoding/json`, `database/sql`, `path/filepath`, `archive/*`, `compress/*`.
- Les seules dépendances externes autorisées sont celles déjà déclarées dans `go.mod` :
  - `modernc.org/sqlite` pour SQLite, sans CGO ;
  - `github.com/jackc/pgx/v5` pour PostgreSQL ;
  - `golang.org/x/crypto/bcrypt` pour les mots de passe ;
  - `github.com/klauspost/compress` uniquement pour lire le zstd des paquets conda `.conda`.
- N’ajouter aucune autre dépendance, aucun appel CGO et aucun outil qui exigerait un accès réseau au moment de l’exécution.
- `compress/bzip2` sait seulement lire. La chaîne de compilation locale n’expose pas `path.Rel` : utiliser `path/filepath.Rel`.
- Rester sur la directive Go de `go.mod`.

## Commentaires

Chaque fonction significative doit être commentée.

- Commenter toute fonction exportée, et toute fonction non exportée qui décide d’un accès, d’un chemin, d’un secret, d’un index, d’un transfert entre instances ou d’une écriture durable.
- Le commentaire dit le rôle de la fonction, et les conditions ou effets de bord qui ne se lisent pas dans la signature : authentification exigée, fichier consommé, erreur renvoyée, état modifié.
- Un commentaire qui répète seulement le nom de la fonction ne suffit pas.
- Les commentaires sont en français, sur la ligne qui précède la déclaration.

## Sécurité

RepoZ tourne sur un réseau isolé. Toute modification doit conserver ces règles.

### Réseau et air-gap

- Le serveur n’émet aucune requête vers Internet : ni listes CVE, ni base Trivy, ni index de paquets, ni télémétrie.
- Les listes de vulnérabilités et le cache Trivy sont déposés localement par un administrateur. Trivy, s’il est lancé, utilise `--skip-db-update`.
- Les échanges entre instances se font uniquement en HTTPS. Une URL de pair en `http://` est refusée.
- Si `internal.ca_file` est renseigné, seule cette autorité est acceptée pour joindre un pair.
- Si `internal.shared_secret` est renseigné, les appels `/internal/` exigent l’en-tête `X-RepoZ-Secret`. Sans ce secret, ces appels exigent HTTPS.

### Authentification et sessions

- Les mots de passe locaux sont hachés avec bcrypt. Les jetons d’API sont stockés sous forme de condensé SHA-256. Le secret d’un jeton n’est montré qu’à sa création.
- Ne jamais placer un secret de jeton, un mot de passe ou une clé dans une URL, un journal, une page HTML ou un message d’erreur.
- Le cookie de session est `HttpOnly`, `SameSite=Lax`, et `Secure` dès que la requête est en HTTPS.
- Après vérification du cookie, recharger l’utilisateur depuis la base : un compte supprimé ou un droit retiré s’applique tout de suite.
- Les en-têtes SSO (`X-Remote-User`, `X-Remote-Groups`) ne sont acceptés que si `auth.trust_headers` est vrai, et seulement depuis la boucle locale ou une adresse de `auth.trusted_proxies`.
- La connexion locale est limitée en nombre d’échecs.
- Un dépôt privé refuse un accès anonyme à l’API et aux téléchargements. L’interface web renvoie alors vers `/login`.

### Autorisation et CSRF

- Chaque lecture, écriture, suppression ou changement d’ACL vérifie le rôle sur le dépôt visé : lecture, puis écriture, puis administration.
- Un jeton limité à un dépôt ne donne pas accès aux autres dépôts. Le contrôle se fait côté serveur, pour l’interface, l’API REST et l’API S3.
- Les POST, PUT et DELETE authentifiés par cookie exigent un jeton CSRF.
- Le CSRF ne saute que si la requête a réellement été authentifiée par Bearer, Basic ou signature S3, ou si le chemin est `/internal/`.
- Ne pas appeler `ParseForm` sur un corps JSON ou un PUT brut : le handler doit encore pouvoir lire ce corps.
- Pour un formulaire multipart, le jeton CSRF se lit avec `ParseMultipartForm`, pas avec `ParseForm`.

### Chemins, fichiers et secrets

- Tout chemin d’artefact, de dépôt, d’archive ou d’import reste sous la racine prévue. Refuser `..`, les chemins absolus et les liens qui sortent de cette racine.
- Les noms de dépôt et les chemins d’artefacts sont validés avant toute lecture ou écriture.
- Un envoi peut être refusé par l’antivirus ou par la taille maximale. Un fichier infecté n’est pas conservé comme artefact disponible.
- Les secrets de configuration restent masqués dans l’export, dans la page d’administration et dans les journaux : secret de session, mot de passe bootstrap, secret partagé, clés S3, mot de passe du DSN.
- `data_dir/session.key` et `data_dir/bootstrap-password` sont créés en mode `0600`.
- Les actions sensibles sont journalisées dans l’audit : connexion, dépôt, suppression, ACL, import, détection antivirus.

### Fédération et données

- Le catalogue distant, la spécialisation et la réplication ne contournent pas les ACL ni le contrôle HTTPS.
- Une liste de vulnérabilités importée ou supprimée est reprise par les pairs. La date d’import d’origine est conservée, et une suppression reste mémorisée. Ce suivi ne dépend pas de `replication.enabled`.
- Le journal d’audit d’un pair se lit à la demande pour l’administration. Chaque ligne indique l’instance. Les entrées distantes ne sont pas recopiées dans la base locale.
- Une réplication ne remplace pas un fichier local par un contenu dont l’empreinte diverge sans laisser de trace : le conflit est audité.
- Les migrations de schéma restent versionnées et s’appliquent à SQLite comme à PostgreSQL. Ne pas modifier une migration déjà publiée : en ajouter une nouvelle.
- SQLite active les clés étrangères. Une requête reste paramétrée : ne pas concaténer une entrée utilisateur dans le SQL.

## Organisation du code

- Point d’entrée : `cmd/repoz`.
- Paquets internes : `config`, `store`, `auth`, `authz`, `storage`, `scan`, `repo`, `index`, `peer`, `maintain`, `server`, `web`, `vuln`, `s3`.
- Artefacts : `<data_dir>/data/<dépôt>/`. Métadonnées : SQLite ou PostgreSQL.
- Un nouveau type de dépôt passe par `RepositoryHandler`.
- Les templates et fichiers statiques sont embarqués depuis `internal/web`.
- L’interface se vérifie dans le navigateur, ou à défaut par `curl` et les tests, sur la page modifiée et sur les parcours voisins.

## Vérification

```bash
go test ./...
make build
```

- Les tests utilisent SQLite par défaut. PostgreSQL ne tourne que si `REPOZ_TEST_POSTGRES` est défini.
- Un changement de sécurité, d’ACL, de chemin, d’index ou de fédération s’accompagne d’un test qui échoue si la règle est retirée.
- Ne pas présenter RepoZ comme prêt pour la production : le README indique un premier déploiement de test ou de laboratoire.

## Documentation

Mettre à jour le document concerné quand le comportement visible change : `README.md`, `docs/INSTALL.md`, `docs/USER-GUIDE.md`, `docs/ADMIN-GUIDE.md`, `docs/ARCHITECTURE.md`. Une tâche encore ouverte se note dans `docs/TODO.md`.
