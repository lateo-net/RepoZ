# Guide utilisateur RepoZ

RepoZ conserve des binaires déposés par les utilisateurs. Il ne sert pas de proxy vers Internet.

## Connexion

- **Compte local** : page `/login`, nom et mot de passe.
- **Kerberos** : si le reverse proxy a authentifié la session, l'accès est direct. Le nom affiché est le nom court du principal (sans `@ROYAUME`).
- **Jeton d'API** : en-tête `Authorization: Bearer <jeton>`, ou mot de passe HTTP Basic (le nom d'utilisateur est ignoré).
- **Compte local en HTTP Basic** : `Authorization: Basic` avec le nom et le mot de passe. Les clients pip, conda, npm, cargo et NuGet utilisent souvent cette forme.

Le jeton se crée dans **Compte**. Le secret n'est affiché qu'une fois. Un jeton peut être limité à un dépôt.

## Dépôts

Le tableau de bord et la page **Dépôts** ne montrent que les dépôts autorisés. Un dépôt public est lisible sans compte ; l'écriture reste soumise aux droits.

Rôles :

| Rôle | Lecture | Écriture | Gestion des ACL du dépôt |
|------|---------|----------|--------------------------|
| read | oui | non | non |
| write | oui | oui | non |
| admin | oui | oui | oui |

Un administrateur global a le rôle admin sur tous les dépôts.

## Déposer un fichier

Depuis la page du dépôt, indiquez le chemin (`libs/exemple.bin`) et le fichier. Le même contenu peut être envoyé par l'API :

```bash
curl -T exemple.bin \
  -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8080/api/v1/repos/libs/artifacts/libs/exemple.bin
```

Téléchargement :

```bash
curl -f -O \
  -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8080/r/libs/libs/exemple.bin
```

Les chemins contenant `..` sont refusés. Chaque fichier reçoit une empreinte SHA-256, renvoyée dans l'en-tête `X-Checksum-SHA256`.

Une suppression place le fichier dans la corbeille du dépôt. Il n'est plus listé ni téléchargeable. Un compte en écriture peut le restaurer depuis la page du dépôt. La purge définitive est une tâche d'administration.

Le catalogue (`/catalog`) montre les fichiers locaux et, si des pairs sont configurés, ceux des autres instances. Un fichier absent ici est d'abord tiré depuis le pair qui le possède lorsque la réplication est active, puis servi. Sinon, le téléchargement est redirigé vers cette instance.

## Index de paquets

Pour un dépôt **pip**, après chaque envoi :

```text
pip install --index-url http://hôte/r/pypi/simple/ paquet
```

Pour un dépôt **deb** :

```text
deb [trusted=yes] http://hôte/r/debian/ ./
```

Le bouton « Régénérer l'index » reconstruit ces fichiers, ainsi que le `repodata.json` conda. Un dépôt **rpm** a besoin de `createrepo_c` sur le serveur.

Pour un dépôt **conda**, déposez `noarch/paquet-1.0-0.conda` (ou `.tar.bz2`) ou `linux-64/…`. Un paquet à la racine est annoncé dans `noarch/`. Le `repodata.json` reprend le nom, la version, le build et les dépendances lus dans `info/index.json`, y compris lorsque ce membre est compressé en zstd.

```text
conda install --channel http://hôte/r/conda paquet
```

Pour un dépôt **npm** :

```text
npm install paquet --registry http://hôte/r/npm/
```

L'archive s'appelle `paquet-1.0.0.tgz`. Un paquet de scope se dépose sous `@scope/paquet/-/paquet-1.0.0.tgz`.

Pour un dépôt **cargo**, l'index sparse est `sparse+http://hôte/r/cargo/`. Le fichier est `nom-1.0.0.crate`. Les dépendances sont lues dans `Cargo.toml` quand le format est simple.

Pour un dépôt **nuget** :

```text
dotnet nuget add source http://hôte/r/nuget/index.json --name repoz
```

Le `.nupkg` doit contenir un `.nuspec` avec l'identifiant et la version.

Pour un dépôt **s3**, l'API est en mode chemin :

```text
aws s3api put-object --endpoint-url http://hôte/s3 --bucket photos --key a.bin --body a.bin
```

La région de signature est libre : elle doit seulement être celle signée par le client. Les clés `s3.access_key` et `s3.secret_key` (ou `REPOZ_S3_ACCESS_KEY` et `REPOZ_S3_SECRET_KEY`) identifient l'utilisateur `s3.user`. Un dépôt public reste lisible sans signature. L'envoi multipart est accepté : initiation, parties, achèvement et abandon. Les parties en cours expirent au bout de sept jours.

Si l'antivirus est activé sur le dépôt et que ClamAV est joignable, un fichier détecté est rejeté et n'est pas conservé.

## Analyse des vulnérabilités

Sur la page d'un dépôt, le bouton **Analyser** (rôle écriture) compare les noms de fichiers pip, Debian, RPM et npm aux listes importées par un administrateur. Le résultat du dépôt reste affiché sur la page, et chaque fichier identifiable montre son propre résultat dans la liste des artefacts. Si un cache Trivy a été déposé et que le binaire est disponible, un second résultat Trivy s'ajoute pour le dépôt. L'absence de Trivy n'efface pas le résultat des listes.

## Types de dépôts

RAW, RPM, DEB, conda, pip, cargo, npm, nuget et s3 acceptent des fichiers. Les index pip, Debian et conda sont régénérés à chaque dépôt. RPM demande `createrepo_c` (ou `createrepo`) au moment de la régénération. npm, cargo et nuget répondent à partir des archives déjà déposées. s3 expose les mêmes fichiers sous `/s3`.

## API

| Méthode | Chemin | Rôle |
|---------|--------|------|
| GET | `/api/v1/me` | compte courant |
| GET | `/api/v1/repos` | dépôts visibles |
| POST | `/api/v1/repos` | créer un dépôt (admin) |
| GET | `/api/v1/repos/{nom}` | détail |
| DELETE | `/api/v1/repos/{nom}` | supprimer (admin) |
| GET | `/api/v1/repos/{nom}/artifacts` | liste (`limit`, `offset`, `prefix`) |
| PUT | `/api/v1/repos/{nom}/artifacts/{chemin}` | dépôt du corps brut |
| GET | `/api/v1/repos/{nom}/artifacts/{chemin}` | téléchargement |
| DELETE | `/api/v1/repos/{nom}/artifacts/{chemin}` | suppression |

Les formulaires du navigateur envoient un jeton CSRF. Un client qui réutilise le cookie de session doit reprendre ce jeton (champ `csrf` ou en-tête `X-CSRF-Token`). Un jeton Bearer n'a pas besoin de CSRF.
