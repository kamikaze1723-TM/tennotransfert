# TennoTransfert

Envoie un dossier complet par un lien, sans zip, directement depuis ton PC ou ton serveur.
Un seul programme pour envoyer, recevoir et servir. Go, sans rien à installer à côté (une bibliothèque D-Bus incluse dans `tiers/`, pour Linux).

## Sur PC (Windows)

Lance `TennoTransfert.exe`. La fenêtre peut être fermée : TennoTransfert continue près de l'horloge.
Clic droit sur l'icône pour quitter. Les réglages sont dans `%AppData%\TennoTransfert`.

## Sur PC (Linux)

Rends `TennoTransfert-x86_64.AppImage` exécutable (`chmod +x`), puis double-clique dessus. Rien à installer.
Au premier lancement, TennoTransfert s'ajoute au menu des applications et ouvre les liens de partage ;
ça se désactive dans Connexion. Les réglages sont dans `~/.config/TennoTransfert`.
Pour construire l'AppImage : `./paquets/linux.sh`.

## Sur serveur

```sh
echo "TENNO_MOT_DE_PASSE=au-moins-10-caracteres" > .env
mkdir -p fichiers && sudo chown 1000:1000 fichiers
docker compose up -d --build
```

Ouvre le port TCP **8443** dans le pare-feu du serveur. Il ne répond que lorsqu'un partage est
actif. L'administration (8444) n'écoute que sur le serveur lui-même. Pour y accéder depuis ton PC :

```sh
ssh -L 8444:localhost:8444 toi@ton-serveur
```

puis `https://localhost:8444` (l'avertissement de certificat est normal). Pour l'exposer
directement, remplace `127.0.0.1:8444:8444` par `8444:8444` et prends un mot de passe solide.
Après cinq mots de passe faux, une adresse doit attendre (de 30 secondes à 5 minutes). Les
connexions, réussies ou refusées, sont écrites dans le journal (`docker compose logs`).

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
| `TENNO_ADMIN` | `127.0.0.1:8444` (`:8444` dans l'image Docker) | Adresse d'écoute de l'administration |
| `TENNO_RACINE` / `TENNO_DONNEES` | `/data` / `/config` | Fichiers accessibles / réglages et clés |
| `TENNO_CERT` / `TENNO_CLE` | certificat auto-signé | Certificat PEM d'un nom de domaine |
| `TENNO_PROXY` | non | `1` derrière un reverse proxy qui gère le HTTPS |
| `TENNO_RESEAU_LOCAL` | non | `1` pour accepter de recevoir depuis une adresse interne (réseau local, serveur lui-même) |

Avec `TENNO_PROXY=1`, mets `TENNO_ADRESSE=https://partage.exemple.fr` et ne rends les
ports 8443 et 8444 joignables que par le proxy : ils répondent alors en HTTP simple.
Le proxy doit transmettre `X-Forwarded-For` et `X-Forwarded-Proto`.

## Le domaine transfert.tennocore.com (annuaire)

Il donne des liens sans alerte de sécurité. Il ne voit passer aucun fichier : il retient
l'adresse des PC qui partagent et fait délivrer à chacun son certificat (la clé privée
reste sur le PC). Le navigateur parle ensuite directement au PC de l'expéditeur.

1. **DNS de tennocore.com**, chez ton registrar (sans proxy Cloudflare : nuage gris) :

   | Type | Nom | Valeur |
   |---|---|---|
   | A | `transfert` | IPv4 du VPS |
   | NS | `p2p.transfert` | `transfert.tennocore.com.` |

   Pas d'enregistrement AAAA pour `transfert` : l'annuaire a besoin de l'IPv4 des PC.

2. **Pare-feu du VPS** : ouvre 53 en UDP et en TCP, 80 et 443 en TCP.

3. **Lancer l'annuaire** (remplace l'IP par celle du VPS) :

   ```sh
   printf 'IP_VPS=203.0.113.10\nTENNO_CONTACT=contact@tennocore.com\n' > .env
   docker compose -f compose.annuaire.yml up -d --build
   ```

4. **Reverse proxy** vers `127.0.0.1:8090`, au choix :

   ```
   # Caddy
   transfert.tennocore.com {
       reverse_proxy 127.0.0.1:8090
   }
   ```

   ```nginx
   # nginx, puis : certbot --nginx -d transfert.tennocore.com
   server {
       listen 80;
       server_name transfert.tennocore.com;
       access_log off;
       location / {
           proxy_pass http://127.0.0.1:8090;
           proxy_set_header Host $host;
           proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
       }
   }
   ```

5. **Vérifier** : `dig NS p2p.transfert.tennocore.com` doit répondre `transfert.tennocore.com.`,
   puis dans l'app, Connexion doit afficher « Liens en transfert.tennocore.com ».

Variables : `TENNO_CONTACT` (adresse affichée sur `/confidentialite` et donnée à Let's Encrypt),
`TENNO_MAGASIN` (lien Microsoft Store, remplace le téléchargement de l'exe), `TENNO_DOMAINE`, `TENNO_ZONE`.
Pour essayer sans entamer le quota : `TENNO_ACME=https://acme-staging-v02.api.letsencrypt.org/directory`
(les navigateurs refusent ces certificats).

Let's Encrypt délivre au plus 50 nouveaux certificats par semaine pour tennocore.com, sous-domaines
compris. C'est le nombre de nouveaux PC par semaine. Demande une augmentation avant une grosse sortie.
Au-delà, l'app utilise les liens par adresse IP et réessaie toute seule.

## Pousser et publier

```sh
gh repo create TennoTransfert --private --source . --push
```

À chaque push sur `main`, GitHub teste le code et publie l'image Docker sur `ghcr.io`.
Un tag `v3.5.0` crée en plus une version avec `TennoTransfert.exe`, l'AppImage et `SHA256SUMS.txt`,
qui permet de vérifier le programme téléchargé (`sha256sum -c SHA256SUMS.txt`).

## Compiler

```sh
go build .                                                            # Linux
GOOS=windows GOARCH=amd64 go build -ldflags "-s -w -H windowsgui" -o TennoTransfert.exe .   # Windows
```

## Sécurité

- Toute personne qui a le lien peut télécharger. Le jeton (144 bits) est après le `#` : il n'est
  jamais envoyé en clair, et un lien créé par glisser-déposer expire au bout de 7 jours.
- Les fichiers passent en TLS. Le lien contient l'empreinte du certificat, et **l'application** la
  vérifie : personne ne peut se glisser entre les deux PC.
- **Dans un navigateur**, avec le certificat auto-signé, cette vérification n'existe pas : le
  destinataire passe un avertissement, et quelqu'un qui contrôle son réseau (Wi-Fi public) pourrait
  intercepter le lien. Pour des fichiers sensibles, fais recevoir par l'application, ou utilise un
  lien `transfert.tennocore.com` ou un autre nom de domaine avec un vrai certificat (`TENNO_CERT` / `TENNO_CLE`, ou un reverse proxy). Un
  certificat renouvelé est pris en compte sans redémarrage.
- Lecture seule : seuls les fichiers listés au moment du partage sont servis. Le port n'est
  ouvert, sur le PC comme sur la box, que tant qu'un partage est actif.
- À la réception, rien n'est écrit hors du dossier choisi, un dossier déjà rempli n'est jamais
  complété sans accord, et sous Windows les fichiers reçus portent la marque « vient d'Internet ».
- Limites connues : le programme Windows n'est pas signé, il ne se met pas à jour tout seul, et le
  contenu des fichiers n'est pas vérifié par une empreinte après transfert.
