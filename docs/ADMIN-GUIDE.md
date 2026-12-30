# Guide administrateur RepoZ

![Logo RepoZ](logo.png)

Ce document décrit les opérations d’administration de RepoZ.

La version actuelle permet de créer des dépôts, des comptes locaux et des ACL, d’activer ou non l’antivirus et la lecture publique, de lancer les routines de maintenance en arrière-plan, de relancer l’antivirus et les analyses de vulnérabilités, d’exporter ou d’importer la configuration et les métadonnées, d’importer des listes de vulnérabilités, de déposer un cache Trivy, et de consulter le journal d’audit.

## Fédération

Les pairs sont listés dans `peers`, avec une URL HTTPS. Un certificat doit être signé par la CA du réseau : si `internal.ca_file` est renseigné, seule cette CA est acceptée. `internal.shared_secret` (ou `REPOZ_SHARED_SECRET`) est facultatif et, s'il est présent, authentifie les appels entre instances (`X-RepoZ-Secret`). Sans secret, ces appels exigent HTTPS. `specializations` indique quelle instance stocke chaque type : si cette instance n’est pas dans la liste, l’envoi est transféré vers un pair compétent. Un dépôt RAW suit aussi l’extension du fichier. `specialization_fallback` vaut `local` (garder le fichier ici si le pair ne répond pas, puis le renvoyer plus tard) ou `reject`. L’administration affiche le dernier contact des pairs et l’état de réplication.

`replication.enabled` recopie périodiquement, depuis les pairs, les artefacts des dépôts qui existent déjà localement. `replication.repos` limite cette copie ; une liste vide concerne tous les dépôts. Tant que la réplication est active, un téléchargement d'un fichier absent le tire d'abord depuis le pair qui le possède, puis le sert. Si la réplication est coupée, cette instance relaie le fichier depuis le pair.

Après un dépôt, une restauration ou une suppression, l'instance prévient les pairs par `POST /internal/notify`. Le pair oublie son cache de catalogue. Si sa réplication est active, il tire le fichier annoncé. Une suppression distante ne retire pas la copie locale : elle cesse seulement d'être annoncée. Si deux copies du même chemin ont des empreintes différentes, la plus récente l'emporte et le conflit apparaît dans **Administration**.

Les listes de vulnérabilités suivent un autre chemin, indépendant de `replication.enabled`. Après un import ou une suppression, l'instance prévient les pairs. Chaque pair tire les listes plus récentes et applique les suppressions. La date d'import d'origine est conservée. Une liste supprimée reste mémorisée, pour qu'un pair en retard ne la réinjecte pas. Un rattrapage périodique reprend les listes si une notification a été manquée. Les analyses déjà enregistrées ne changent qu'à la prochaine analyse. Le cache Trivy et les signatures ClamAV ne sont pas répliqués par ce mécanisme.

Le journal d'audit reste local à chaque instance. À l'ouverture de **Administration**, la page lit les 50 dernières entrées de cette instance et de chaque pair, et indique l'instance sur chaque ligne. Ces entrées distantes ne sont pas recopiées dans la base locale. Si un pair ne répond pas, son journal manque et la page le signale.

## 1. Accès administrateur

L’accès administrateur est accordé :
- aux comptes locaux explicitement marqués `is_admin`,
- aux utilisateurs dont l’un des groupes Active Directory figure dans `ad_admin_groups` de la configuration.

## 2. Gestion des dépôts

- Création, suppression, modification du type et de la description.
- Activation / désactivation de l’analyse antivirus (ClamAV) **par dépôt**.
- Gestion des ACL (lecture / écriture / administration) pour utilisateurs et groupes.
- Génération ou régénération des index (repodata RPM et conda, Packages, simple index pip). npm, cargo et NuGet n'ont pas de fichier d'index à régénérer : la réponse est calculée à la lecture.
- Dépôt de type `s3` : les objets sont aussi accessibles par l'API S3 sous `/s3`, y compris l'envoi multipart. La création d'un compartiment par `PUT` exige un administrateur. La clé de signature est dans la configuration, pas dans l'interface.

## 3. Analyse de sécurité

### Antivirus (ClamAV)
- Activé par défaut sur les uploads utilisateurs.
- Peut être désactivé dépôt par dépôt.
- En cas de détection : rejet de l’upload + journalisation.
- `antivirus.notify_admin` (vrai par défaut) affiche les détections récentes dans **Administration**. Le passer à `false` masque ce bloc ; le journal d'audit les conserve.

### Listes de CVE et bases de vulnérabilités

Depuis **Administration → Vulnérabilités**, importez un fichier déjà téléchargé. RepoZ ne contacte aucune source. Si des pairs sont déclarés, la liste est ensuite reprise par les autres instances.

| Format | Contenu accepté |
|--------|-----------------|
| **simple** | une entrée par ligne : `écosystème paquet version identifiant [sévérité]` |
| **OSV** | objet JSON, tableau, NDJSON, gzip, ou zip de fichiers JSON |
| **NVD** | JSON 2.0 (`vulnerabilities`) ou 1.1 (`CVE_Items`), gzip accepté |
| **GitHub Advisory** | JSON `ghsa_id` avec `vulnerabilities`, ou export OSV du dépôt d'avis |

Seuls les CPE dont le vendeur est `python` / `pypi`, `debian`, `npm` / `nodejs` ou `redhat` / `fedoraproject` sont retenus, et seulement avec une version exacte. Les écosystèmes reconnus sont `pypi`, `debian`, `npm`, `rpm`, `cargo`, `go` et `maven`. L’import est borné à 200 000 enregistrements et 512 Mio.

Le bouton **Analyser** d’un dépôt pip, Debian, RPM, npm, conda, cargo ou NuGet rapproche le nom de fichier. La comparaison suit l’écosystème : PEP 440 pour pip et conda, l’ordre Debian pour les `.deb`, l’ordre RPM, et SemVer pour npm, cargo et NuGet. `1.9` précède `1.10`, une préversion précède la version finale, et le tilde Debian ou RPM précède la version sans tilde. En PEP 440, `1.0` équivaut à `1.0.0`. Une version OSV listée explicitement ne s’étend pas à l’intervalle.

#### Sources à préparer hors ligne

| Source | URL | Remarque |
|--------|-----|----------|
| **OSV** | https://osv.dev/ et https://osv-vulnerabilities.storage.googleapis.com/ | Le plus adapté à un import par écosystème |
| **NVD** | https://nvd.nist.gov/vuln/data-feeds | Beaucoup d’entrées sans paquet exploitable sont ignorées |
| **GitHub Advisory** | https://github.com/advisories | Export JSON ou clone du dépôt, déjà au format OSV |
| **Trivy DB** | https://aquasecurity.github.io/trivy/ | Bundle à déposer, pas à laisser Trivy télécharger |

#### Définitions Trivy

**Mettre à jour les définitions Trivy** extrait une archive tar, tar.gz ou zip dans `data_dir/trivy-cache`. Les liens symboliques et les chemins qui sortent du cache sont refusés. Lors d’une analyse, si ce cache contient des fichiers, RepoZ lance `trivy fs --skip-db-update`. Le binaire vient du `PATH`, de `trivy.binary` ou de `REPOZ_TRIVY_BIN`. S’il manque, le résultat des listes est conservé et la page le signale.

## 4. Maintenance

Depuis **Administration → Maintenance** :

- Rescanner le filesystem (prise en compte des fichiers déposés manuellement, et retrait des métadonnées orphelines)
- Recalculer les empreintes SHA-256
- Vérifier l’intégrité (fichiers absents ou non indexés, sans modification)
- Régénérer les index pip, Debian, conda et RPM
- Purger la corbeille (suppression définitive des fichiers marqués)
- Relancer l’antivirus sur un dépôt ou sur toute l’instance
- Relancer le rapprochement des listes, puis Trivy si un cache est présent

Chaque action crée une tâche. La requête rend la main tout de suite ; l’avancement, le message et le détail s’affichent dans **Administration → Tâches**. Une seule tâche s’exécute à la fois. Tant qu’elle est en file ou en cours, la page se rafraîchit. Un arrêt du serveur marque la tâche interrompue comme échouée. Le rescan périodique attend la fin de la tâche en cours.

`maintenance.interval` planifie une vérification d'intégrité. La valeur `off`, `0` ou l'absence du champ la coupe. Si une autre tâche est déjà en cours, l'échéance est ignorée jusqu'à la suivante. Le résultat apparaît dans **Tâches**, comme une vérification lancée à la main.

La relance antivirus n’efface pas un fichier déjà stocké : une détection est journalisée et reprise dans le détail de la tâche. Si ClamAV est désactivé ou indisponible sans être obligatoire, la tâche se termine avec un message explicite.

Une suppression utilisateur ne détruit pas tout de suite le fichier : il passe dans `data_dir/trash` et disparaît des listes, des index et des téléchargements. Un fichier reposé au même chemin remplace l’entrée en corbeille. La réplication ne ramène pas un artefact supprimé localement, sauf si le pair en publie une version plus récente que la suppression.

## 5. Export et import

**Exporter la configuration et les métadonnées** écrit `data_dir/exports/repoz-export-<id>.json`. Le fichier contient les comptes, les ACL, les métadonnées d’artefacts, les jetons sous forme de hash, les listes de vulnérabilités et les derniers résultats d’analyse. Les empreintes de mots de passe y figurent : traitez l’export comme un secret. Les secrets de configuration (`session_secret`, mot de passe bootstrap, secret interne, `s3.access_key`, `s3.secret_key`, mot de passe éventuel du DSN) sont remplacés par `***`.

**Importer** restaure ces métadonnées. Les fichiers des dépôts ne sont pas dans l’export : ils doivent déjà être présents dans `data_dir/data`, puis un rescan peut réaligner la base si besoin. Si l’export contient une configuration et que le serveur a chargé un fichier, ce fichier est réécrit ; les champs secrets vides ou masqués conservent les valeurs en cours. Si le fichier de configuration n'est pas accessible en écriture, la copie est enregistrée dans `data_dir/config.imported.json`. Le processus continue avec l’ancienne configuration jusqu’au redémarrage.

## 6. Fédération (instances multiples)

- Déclaration des pairs, uniquement en HTTPS
- Visualisation du catalogue global
- Configuration des spécialisations par type de dépôt
- Activation éventuelle de la réplication, du tirage à la demande et de la notification des pairs
- Consultation des pairs, des groupes et de la configuration masquée dans **Administration**
- Consultation à la demande du journal d'audit de chaque pair, avec le nom de l'instance

## 7. Journaux et audit

Toutes les actions sensibles (création de dépôt, changement d’ACL, imports de vulnérabilités, maintenance, etc.) sont journalisées et consultables dans l’interface. Sur une fédération, le journal d’**Administration** réunit les entrées récentes de cette instance et des pairs, chacune avec le nom de l’instance concernée. Un pair injoignable est signalé ; ses entrées ne sont pas conservées localement.

---

*Document maintenu en parallèle du projet.*
