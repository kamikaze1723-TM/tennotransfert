# TennoTransfert

Envoie un dossier complet par un lien, sans zip, directement depuis ton PC ou ton serveur.
Un seul programme pour envoyer, recevoir et servir. Go, sans dépendance externe.

## Sur PC (Windows)

Lance `TennoTransfert.exe`. La fenêtre peut être fermée : TennoTransfert continue près de l'horloge.
Clic droit sur l'icône pour quitter. Les réglages sont dans `%AppData%\TennoTransfert`.

## Sur serveur

```sh
echo "TENNO_MOT_DE_PASSE=au-moins-10-caracteres" > .env
mkdir -p fichiers && sudo chown 1000:1000 fichiers
docker compose up -d --build
```

Ouvre le port TCP **8443** dans le pare-feu du serveur. L'administration (8444) n'écoute
que sur le serveur lui-même. Pour y accéder depuis ton PC :

```sh
ssh -L 8444:localhost:8444 toi@ton-serveur
```

puis `https://localhost:8444` (l'avertissement de certificat est normal). Pour l'exposer
directement, remplace `127.0.0.1:8444:8444` par `8444:8444` et prends un mot de passe solide.

**Mettre des fichiers dessus :** partage le dossier depuis l'app de ton PC, puis colle le
lien dans « Recevoir » sur le serveur. Il sera ensuite dans `fichiers/`, prêt à être partagé
même PC éteint.

Sans Docker : voir `tennotransfert.service`.

### Variables

| Variable | Défaut | Rôle |
|---|---|---|
| `TENNO_MOT_DE_PASSE` | tiré au hasard, affiché au premier lancement | Accès à l'administration |
| `TENNO_ADRESSE` | IP publique détectée | IP, domaine, ou URL `https://` complète |
| `TENNO_PORT` / `TENNO_PORT_PUBLIC` | 8443 / le même | Port d'écoute / port mis dans les liens |
| `TENNO_ADMIN` | `:8444` | Adresse d'écoute de l'administration |
| `TENNO_RACINE` / `TENNO_DONNEES` | `/data` / `/config` | Fichiers accessibles / réglages et clés |
| `TENNO_CERT` / `TENNO_CLE` | certificat auto-signé | Certificat PEM d'un nom de domaine |
| `TENNO_PROXY` | non | `1` derrière un reverse proxy qui gère le HTTPS |

Avec `TENNO_PROXY=1`, mets `TENNO_ADRESSE=https://partage.exemple.fr` et ne rends les
ports 8443 et 8444 joignables que par le proxy : ils répondent alors en HTTP simple.

## Pousser et publier

```sh
gh repo create tennotransfert --private --source . --push
```

À chaque push sur `main`, GitHub teste le code et publie l'image Docker sur `ghcr.io`.
Un tag `v3.1.0` crée en plus une version avec `TennoTransfert.exe`.

## Compiler

```sh
go build .                                                            # Linux
GOOS=windows GOARCH=amd64 go build -ldflags "-s -w -H windowsgui" -o TennoTransfert.exe .   # Windows
```

## Sécurité

- Toute personne qui a le lien peut télécharger. Le jeton (144 bits) est après le `#`, il ne circule jamais en clair.
- Tout passe en TLS. Le lien contient l'empreinte du certificat, l'application la vérifie.
- Lecture seule : seuls les fichiers listés au moment du partage sont servis.
