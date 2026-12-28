# Guide administrateur RepoZ

Ce document décrit les opérations d’administration de RepoZ.

## 1. Accès administrateur

L’accès administrateur est accordé :
- aux comptes locaux explicitement marqués `is_admin`,
- aux utilisateurs dont l’un des groupes Active Directory figure dans `ad_admin_groups` de la configuration.

## 2. Gestion des dépôts

- Création, suppression, modification du type et de la description.
- Activation / désactivation de l’analyse antivirus (ClamAV) **par dépôt**.
- Gestion des ACL (lecture / écriture / administration) pour utilisateurs et groupes.
- Génération ou régénération des index (repodata, Packages, simple index, etc.).

## 3. Analyse de sécurité

### Antivirus (ClamAV)
- Activé par défaut sur les uploads utilisateurs.
- Peut être désactivé dépôt par dépôt.
- En cas de détection : rejet de l’upload + journalisation.

### Listes de CVE et bases de vulnérabilités

L’administrateur peut importer des listes de vulnérabilités depuis l’interface web  
(**Administration → Vulnérabilités → Importer une liste**).

#### Sources fiables recommandées

Téléchargez les fichiers depuis un poste connecté à Internet, puis injectez-les dans RepoZ.

| Source | URL | Format / remarques |
|--------|-----|--------------------|
| **NVD (NIST)** | https://nvd.nist.gov/vuln/data-feeds | Flux JSON officiels (`nvdcve-1.1-*.json.gz`) |
| **OSV (Google)** | https://osv.dev/ <br> Export : https://osv-vulnerabilities.storage.googleapis.com/ | Très adapté air-gap, par écosystème |
| **GitHub Advisory Database** | https://github.com/advisories | Export ou clone du dépôt |
| **Trivy DB** | https://github.com/aquasecurity/trivy-db <br> Doc offline : https://aquasecurity.github.io/trivy/ | Bundles utilisés par Trivy |

**Recommandation** : privilégier **OSV** et **Trivy DB** pour un usage air-gap (conçus pour fonctionner offline).

#### Mise à jour des définitions Trivy
Depuis l’interface : **Administration → Vulnérabilités → Mettre à jour les définitions Trivy**.  
Téléversez le bundle téléchargé depuis les releases de `trivy-db`.

## 4. Maintenance

Depuis **Administration → Maintenance** :

- Rescanner le filesystem (prise en compte des fichiers déposés manuellement)
- Recalculer les checksums
- Nettoyer les métadonnées orphelines
- Régénérer les index de dépôts
- Vérifier l’intégrité
- Relancer les analyses antivirus / Trivy
- Exporter / importer la configuration

Les tâches s’exécutent en arrière-plan avec suivi de progression.

## 5. Fédération (instances multiples)

- Déclaration des pairs
- Visualisation du catalogue global
- Configuration des spécialisations par type de dépôt
- Activation éventuelle de la réplication

## 6. Journaux et audit

Toutes les actions sensibles (création de dépôt, changement d’ACL, imports de vulnérabilités, maintenance, etc.) sont journalisées et consultables dans l’interface.

---

*Document maintenu en parallèle du projet.*
