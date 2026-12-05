# Cours 04 : double authentification, PWA et intégration continue

> Fichiers : `src/server/auth/{totp,secretbox,two-factor}.ts`, `src/app/api/account/2fa/**`, `src/components/SecurityPanel.tsx`, `src/app/manifest.ts`, `public/icons/*`, `.github/workflows/ci.yml`, `.github/dependabot.yml`, migration `drizzle/0001_two_factor.sql`
> 38 tests (7 nouveaux, dont les vecteurs officiels des RFC) · parcours 2FA vérifié dans Chrome mobile

---

## Partie A : la double authentification (TOTP)

### A.1 À quoi sert la 2FA dans une architecture zero-knowledge ?

Question légitime : si le serveur ne peut rien déchiffrer, pourquoi le protéger davantage ?

Parce que le **blob chiffré** reste une cible. Un attaquant qui obtient ton mot de passe maître (hameçonnage, keylogger sur un PC public, mot de passe réutilisé) pourrait se connecter depuis n'importe où, récupérer `wrappedVaultKey` et les entrées, puis déchiffrer tranquillement chez lui. La 2FA ajoute **un facteur d'une autre nature** :

| Facteur | Nature | Exemple |
|---|---|---|
| 1 | ce que tu **sais** | mot de passe maître |
| 2 | ce que tu **possèdes** | ton téléphone, qui contient le secret TOTP |

Compromettre les deux en même temps est beaucoup plus difficile.

Limite à connaître : la 2FA protège l'**accès au serveur**, pas le chiffrement. Si un attaquant vole directement la base (cours 02), la 2FA n'intervient pas. Il lui reste alors à bruteforcer Argon2id, ce qui est le rôle du mot de passe maître.

### A.2 HOTP et TOTP (RFC 4226 et RFC 6238)

**HOTP** (*HMAC-based One-Time Password*) :

```
HOTP(K, C) = Tronque( HMAC-SHA1(K, C) ) mod 10⁶
```

- `K` : secret partagé de 160 bits ;
- `C` : compteur sur 8 octets ;
- la **troncature dynamique** prend les 4 bits de poids faible du dernier octet du MAC comme position (*offset*), lit 31 bits à cet endroit (le bit de signe est masqué pour éviter les ambiguïtés signé/non signé), puis garde 6 chiffres.

**TOTP**, c'est HOTP avec `C = ⌊temps Unix / 30⌋`. Ton téléphone et le serveur calculent le même code chacun de leur côté, **sans communiquer**. Il suffit que leurs horloges soient à peu près synchronisées.

Pourquoi SHA-1, réputé cassé ? Les attaques sur SHA-1 sont des **collisions** (trouver deux messages de même empreinte). HMAC-SHA1 n'en dépend pas : sa sécurité repose sur la pseudo-aléa de la fonction de compression, toujours solide. Toutes les applis d'authentification supportent SHA-1, mais pas toutes SHA-256. C'est donc le choix de la **compatibilité**, et il est sûr dans ce contexte.

Nos tests vérifient les **vecteurs officiels** des deux RFC (par exemple `T=59 → 94287082`). Une implémentation crypto maison sans vecteurs de test n'est pas digne de confiance.

### A.3 Les détails qui font la différence

- **Fenêtre ±1 pas** : on accepte le code précédent, l'actuel et le suivant. Ça tolère ±30 s de décalage d'horloge et le temps de frappe ;
- **Anti-rejeu** : `totp_last_step` mémorise le dernier pas accepté. Un code intercepté (par-dessus l'épaule, ou par un site de phishing qui le relaie) **ne peut pas resservir**. Beaucoup d'implémentations oublient cette règle, que la RFC 6238 §5.2 recommande pourtant ;
- **Le 2e facteur n'est demandé qu'APRÈS un mot de passe correct**. Sinon, un inconnu apprendrait que ton compte a la 2FA activée (fuite d'information) ;
- **Un mauvais code compte comme un échec de connexion** : le verrouillage progressif (cours 02) s'applique. Sans ça, un attaquant ayant ton mot de passe pourrait tester les 10⁶ codes possibles ;
- **Activation en deux temps** : le secret reste « en attente » (`totp_pending_secret`) jusqu'à ce que tu prouves, avec un premier code, que ton appli l'a bien enregistré. Sans cette étape, un QR mal scanné te bloquerait hors de ton compte.

### A.4 Le secret TOTP est chiffré côté serveur (`secretbox.ts`)

Contrairement à tes mots de passe, le serveur **doit** pouvoir relire le secret TOTP pour vérifier les codes. On ne peut donc pas le hacher. On le chiffre en AES-256-GCM avec une clé dérivée du pepper par **HKDF** (étiquette `vault/v1/server-secretbox`). Une fuite de la base seule ne révèle pas le secret.

L'AAD vaut `totp:<userId>` : le secret chiffré d'un utilisateur ne peut pas être copié sur la ligne d'un autre. C'est le même principe anti-substitution qu'au cours 01.

### A.5 Les codes de secours

Si tu perds ton téléphone, sans plan B tu perds ton vault. À l'activation, on génère **8 codes** `XXXX-XXXX` (40 bits aléatoires chacun) :
- affichés **une seule fois** ;
- stockés uniquement sous forme de `HMAC(pepper, code)`, comme l'authKey ;
- **à usage unique** : un code utilisé est retiré de la liste.

Conseil : imprime-les ou écris-les sur papier, **pas dans ce vault**. Il faut pouvoir y accéder justement quand le vault t'est inaccessible.

### A.6 Le QR code est généré localement

Le QR encode l'URI `otpauth://totp/Vault:email?secret=…`, que toutes les applis comprennent (Aegis, Google Authenticator, 1Password, Bitwarden…). On le génère **dans le navigateur** avec `uqr`, une petite bibliothèque sans dépendance. Beaucoup de tutoriels utilisent une API web de QR codes : ce serait **envoyer ton secret 2FA à un tiers**. Le SVG est ensuite affiché via une URL `data:`, autorisée par notre CSP (`img-src data:`), sans `dangerouslySetInnerHTML`.

### A.7 Changement du mot de passe maître dans l'interface

Le flux réutilise tout ce qu'on a construit :
1. dérive l'authKey actuelle (prouve au serveur que tu connais l'ancien mot de passe) ;
2. `changeMasterPassword` : nouveau sel, nouvelles clés, **même clé de vault ré-emballée** (cours 01, §4). Aucune entrée n'est re-chiffrée ;
3. le serveur révoque toutes tes **autres** sessions (cours 02, §4).

---

## Partie B : la PWA (*Progressive Web App*)

### B.1 Ce qui rend l'app installable

| Élément | Rôle |
|---|---|
| `manifest.webmanifest` (`app/manifest.ts`) | nom, couleurs, `display: standalone` (plein écran, sans barre d'adresse), icônes |
| icônes 192 et 512 px | écran d'accueil Android, écran de démarrage |
| icône `maskable` | Android découpe l'icône en cercle, carré arrondi… Le dessin reste dans la « zone sûre » (80 % central) |
| `apple-icon.png` + `appleWebApp` | iOS n'utilise pas les icônes du manifeste |
| `viewportFit: "cover"` + `env(safe-area-inset-*)` | occupe tout l'écran sans passer sous l'encoche |

Pour installer sur ton téléphone : ouvre l'URL, puis **Partager → Sur l'écran d'accueil** (iPhone) ou **⋮ → Installer l'application** (Android).

### B.2 Pourquoi PAS de *service worker* (pour l'instant)

Un service worker permet le mode hors ligne. C'est tentant, mais c'est un **choix de sécurité délibéré** de ne pas en mettre :

1. **Persistance d'une compromission** : un service worker reste installé dans le navigateur et intercepte toutes les requêtes. Si une version malveillante était servie une seule fois, elle pourrait continuer à servir du code piégé même après correction côté serveur, jusqu'à sa mise à jour. Sans service worker, chaque chargement récupère le code frais, et la correction est immédiate ;
2. **Le hors-ligne exige de stocker le vault chiffré sur l'appareil** (IndexedDB), avec sa propre logique de synchronisation et de conflits. C'est faisable, et le blob est chiffré donc sûr au repos, mais c'est un chantier à part entière.

Chrome et Safari n'exigent plus de service worker pour l'installation. On garde donc l'installabilité sans en payer le coût. On pourra ajouter le hors-ligne plus tard, en connaissance de cause.

---

## Partie C : l'intégration continue (`.github/workflows/ci.yml`)

À chaque push et chaque pull request, GitHub Actions exécute, dans l'ordre :

1. `npm ci --ignore-scripts` : installe **exactement** le `package-lock.json` (échoue s'il diverge de `package.json`). `--ignore-scripts` empêche les scripts `postinstall` des dépendances de s'exécuter : c'est le vecteur classique des attaques de la *supply chain* npm ;
2. `npm audit --omit=dev --audit-level=high` : échoue si une dépendance **de production** a une vulnérabilité connue grave ;
3. typecheck strict, 38 tests, build de production.

### Durcissement du workflow lui-même

- **`permissions: contents: read`** : par défaut, le jeton `GITHUB_TOKEN` peut écrire dans le dépôt. On applique le **principe du moindre privilège** ;
- **Actions épinglées par SHA** (`actions/checkout@d23441a…`) et non par tag (`@v6`). Un tag est un pointeur **modifiable** : si le compte d'un mainteneur était compromis, `v6` pourrait pointer vers du code malveillant qui s'exécuterait dans ta CI. Un SHA de commit est **immuable**. C'est exactement ce qui s'est passé avec `tj-actions/changed-files` en 2025 ;
- `persist-credentials: false` : le jeton n'est pas laissé dans `.git/config` pour les étapes suivantes ;
- `concurrency` : un nouveau push annule le run précédent sur la même branche ;
- `timeout-minutes` : un job bloqué ne consomme pas tes minutes indéfiniment.

### Dependabot (`.github/dependabot.yml`)

Chaque semaine, Dependabot ouvre des PR pour mettre à jour les dépendances npm **et** les SHA des actions. Combiné à la CI, chaque mise à jour est testée automatiquement avant que tu la fusionnes. Les mises à jour mineures sont groupées pour éviter une avalanche de PR.

Nos dépendances de production, toutes épinglées à la version exacte (`--save-exact`) : `next`, `react`, `react-dom`, `drizzle-orm`, `pg`, `zod`, `hash-wasm`, `uqr`. Chaque ligne de cette liste est du code qui s'exécute à côté de tes secrets : on la garde courte.

---

## Vérifié dans Chrome (mobile 390 × 844)

1. activation 2FA par QR, puis 8 codes de secours affichés ;
2. changement du mot de passe maître depuis l'interface ;
3. connexion : refus d'un mauvais code, acceptation du bon ;
4. connexion avec un code de secours ;
5. manifeste PWA servi (`standalone`, 3 icônes) ;
6. aucune erreur ni violation CSP dans la console.

| Configuration 2FA | Connexion avec 2FA |
|---|---|
| ![](../screenshots/mobile-2fa.png) | ![](../screenshots/mobile-login-2fa.png) |

**Prochaine étape** : le déploiement sur Vercel avec la base Neon.
