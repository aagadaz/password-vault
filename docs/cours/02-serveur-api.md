# Cours 02 : le serveur, la base et l'API

> Fichiers : `src/server/**`, `src/app/api/**`, `src/proxy.ts`, `next.config.ts`, `drizzle/` · 31 tests (15 nouveaux) · `next build` OK

Le cours 01 a construit la crypto côté client. Ici, on construit un serveur qui **ne peut pas** lire tes données, même s'il le voulait. Son rôle se limite à trois choses : authentifier, stocker des blobs opaques, et isoler les comptes. Retiens bien ce principe d'architecture : *le serveur est un coffre-fort aveugle, pas un gardien de confiance*.

---

## 1. Architecture en couches

```
Requête HTTP
   │
   ▼
src/app/api/**/route.ts   ← couche HTTP : fine, sans logique métier
   │  handler() : CSRF, erreurs ; parseJson() : Zod ; requireSession()
   ▼
src/server/*/service.ts   ← logique métier pure : prend une `db`, renvoie des données
   │
   ▼
Drizzle ORM → PostgreSQL
```

**Pourquoi séparer route et service ?** C'est le principe de **séparation des préoccupations**. Le service ne sait rien de HTTP : il reçoit une `db` en paramètre (**injection de dépendance**). On peut donc le tester avec une base en mémoire, le réutiliser depuis un script, ou changer de framework sans le réécrire. Les routes font 5 à 10 lignes et se lisent d'un coup d'œil, ce qui facilite l'audit de sécurité.

---

## 2. Le schéma PostgreSQL (`src/server/db/schema.ts`)

### Table `users`

| Colonne | Contenu | Si elle fuit… |
|---|---|---|
| `email` | identifiant | on sait que tu as un compte |
| `auth_hash` | HMAC(pepper, authKey) | inutilisable sans le pepper (variable d'environnement) |
| `kdf_salt`, `kdf_params` | public par conception | rien |
| `wrapped_vault_key` | clé de vault chiffrée | il faut bruteforcer Argon2id 64 Mio sur ton mot de passe maître |
| `failed_logins`, `locked_until` | anti-bruteforce | rien |

L'index unique porte sur `lower(email)` : c'est un **index fonctionnel**. `Moi@x.fr` et `moi@x.fr` ne peuvent pas coexister, et la recherche insensible à la casse utilise l'index au lieu de parcourir toute la table.

### Table `sessions`

L'`id` est le **SHA-256 du jeton**, pas le jeton. Même principe que pour un mot de passe : si la table fuit, l'attaquant ne peut pas fabriquer un cookie valide, car SHA-256 n'est pas inversible. Ici un hash rapide suffit, puisque le jeton fait 256 bits aléatoires et qu'aucun dictionnaire n'existe.

### Table `vault_items`

- **`id` généré côté client.** C'est subtil : l'id sert d'AAD au chiffrement (cours 01, §3.2). Le client doit donc le connaître *avant* de chiffrer, c'est-à-dire avant tout aller-retour serveur. On utilise un UUID v4 (122 bits aléatoires), donc pas de collision en pratique. Si collision ou tentative malveillante, `ON CONFLICT DO NOTHING` + 409.
- **`revision`** : verrou optimiste (voir §6).
- **`deleted_at`** : suppression logique (*soft delete*), indispensable à la synchronisation multi-appareils (voir §6).
- `ON DELETE CASCADE` : supprimer un utilisateur supprime ses sessions et ses entrées. Pas de données orphelines.

L'index composite `(user_id, updated_at)` correspond exactement à la requête de synchronisation « mes entrées modifiées depuis T ».

### Les migrations (`drizzle/0000_init.sql`)

Drizzle génère le SQL à partir du schéma TypeScript (`npm run db:generate`). Ce fichier est **versionné** : c'est l'historique de l'évolution de ta base, rejouable sur n'importe quel environnement. Les tests appliquent ces mêmes migrations, donc une migration cassée fait échouer la CI.

---

## 3. L'authentification

### 3.1 Le protocole en deux temps

```
Client                                         Serveur
  │ POST /prelogin {email}                        │
  │──────────────────────────────────────────────▶│
  │◀──────────── {kdfSalt, kdfParams} ────────────│
  │                                               │
  │ Argon2id(mdp, sel) → clé maître               │
  │ HKDF → authKey, encKey                        │
  │                                               │
  │ POST /login {email, authKey}                  │
  │──────────────────────────────────────────────▶│ HMAC(pepper, authKey) == auth_hash ?
  │◀──── Set-Cookie + {wrappedVaultKey} ──────────│
  │                                               │
  │ AES-GCM-decrypt(encKey, wrappedVaultKey)      │
  │ → clé de vault en mémoire                     │
```

Le serveur ne voit **jamais** le mot de passe, ni la clé maître, ni encKey. Il voit l'authKey, qui est une branche HKDF séparée et dont on ne peut pas remonter.

### 3.2 Pourquoi HMAC + pepper et pas Argon2 côté serveur ? (`auth/hash.ts`)

Réflexe classique : « on hache les mots de passe avec Argon2/bcrypt ». C'est juste pour un mot de passe *humain*, à faible entropie. Mais l'authKey fait **256 bits d'entropie**. Aucun dictionnaire ne s'applique, et une fonction lente ne protégerait rien de plus : 2²⁵⁶ essais, c'est hors de portée même à une opération par essai.

La vraie menace est ailleurs. Si la base fuit, l'attaquant a le sel et la clé emballée, donc il peut **déjà** attaquer ton mot de passe hors ligne via Argon2id. Un Argon2 serveur n'ajouterait rien.

On utilise donc **HMAC-SHA-256 avec un pepper**. Le pepper est un secret de 32 octets stocké dans les variables d'environnement Vercel, **pas dans la base**. Une fuite de la base seule ne permet même pas de tester une authKey candidate : il faudrait compromettre deux systèmes distincts. C'est de la **défense en profondeur**. Le préfixe `"vault/v1/auth-hash\0"` est une séparation de domaine, comme au cours 01.

Attention, opérationnellement : **ne change jamais `AUTH_PEPPER`** une fois des comptes créés, sinon plus personne ne peut se connecter.

### 3.3 Comparaison en temps constant

`timingSafeEqual` compare tous les octets, quoi qu'il arrive. Une comparaison naïve (`===`) s'arrête au premier octet différent. En mesurant finement le temps de réponse sur des milliers de requêtes, on peut deviner le hash octet par octet : c'est une **attaque temporelle** (*timing attack*).

### 3.4 Anti-énumération des comptes

Un attaquant ne doit pas pouvoir savoir si `toi@exemple.fr` a un compte :

- **Prélogin** : pour un email inconnu, on renvoie un sel **factice mais déterministe**, `HMAC(pepper, email)`. S'il était aléatoire, deux appels successifs renverraient deux sels différents, ce qui trahirait l'absence de compte. Un test vérifie cette stabilité.
- **Login** : même code d'erreur (`invalid_credentials`) et même travail (un HMAC est calculé même sans compte) dans les deux cas.

### 3.5 Le verrouillage progressif

Après 5 échecs : 1 min, puis 2, 4, 8… jusqu'à 60 min (**backoff exponentiel**). L'état est stocké en base plutôt qu'en mémoire, parce que sur Vercel chaque requête peut tomber sur une instance différente : un compteur en RAM serait inutile.

Compromis assumé : quelqu'un qui connaît ton email peut te bloquer temporairement (déni de service ciblé). Pour un vault personnel, c'est acceptable. Le bruteforce, lui, devient impossible : on passe d'environ 10⁹ essais par seconde à moins de 30 par heure.

### 3.6 Inscription fermée

Par défaut, **seul le premier compte peut s'inscrire** (`ALLOW_REGISTRATION=false`). Ton vault est sur Internet : sans ça, n'importe qui pourrait y créer un compte et consommer ta base.

Le serveur impose aussi un **plancher sur les paramètres Argon2** (≥ 19 Mio, ≥ 2 itérations). Un client compromis ou bogué ne peut pas enregistrer un compte avec une KDF affaiblie. Un test le vérifie.

---

## 4. Les sessions (`auth/sessions.ts`)

**Jeton opaque en base vs JWT.** Un JWT est signé et autoporteur : le serveur n'a rien à stocker, mais on **ne peut pas le révoquer** avant expiration. Pour un gestionnaire de mots de passe, la révocation est indispensable : déconnexion réelle, et déconnexion des autres appareils après un changement de mot de passe. D'où des sessions en base.

Le cookie `__Host-vault_session` :

| Attribut | Protection |
|---|---|
| préfixe `__Host-` | le navigateur exige `Secure`, `Path=/` et **aucun** `Domain` : un sous-domaine compromis ne peut pas l'écraser |
| `HttpOnly` | invisible pour JavaScript : un XSS ne peut pas le voler |
| `Secure` | jamais envoyé en HTTP clair |
| `SameSite=Strict` | jamais envoyé par une requête issue d'un autre site : première barrière CSRF |
| `expires` 12 h | durée de vie absolue |

---

## 5. La couche HTTP (`server/http.ts`)

### 5.1 Défense CSRF en trois couches

Le CSRF (*Cross-Site Request Forgery*) consiste à piéger ton navigateur pour qu'il envoie une requête authentifiée depuis un site malveillant.

1. `SameSite=Strict` sur le cookie ;
2. vérification de l'en-tête **`Origin`** sur toute requête non-GET : le navigateur le remplit lui-même, un site tiers ne peut pas le falsifier ;
3. **`Content-Type: application/json` obligatoire** : un formulaire HTML ne peut envoyer que `form-urlencoded`, `multipart` ou `text/plain`. Envoyer du JSON cross-origin exige une requête *preflight* CORS, que notre serveur ne valide jamais.

Chacune suffirait presque seule. Les trois ensemble, c'est la défense en profondeur.

### 5.2 Validation Zod (`validation.ts`)

**Ne jamais faire confiance au client.** Chaque corps de requête est validé :
- en **forme** : types, base64 valide, UUID, email ;
- en **taille** : un blob ≤ ~64 Kio, un corps ≤ 128 Kio. Sans limites, un attaquant authentifié pourrait remplir ta base ou saturer la mémoire (DoS) ;
- **`strictObject`** : tout champ inconnu fait échouer la requête. Ça empêche l'*assignation de masse* (*mass assignment*), par exemple un `{"isAdmin": true}` glissé dans le corps et recopié en base.

### 5.3 Gestion d'erreurs centralisée

Le wrapper `handler()` transforme toute erreur en JSON homogène `{ "error": "code_stable" }`. Les erreurs inattendues donnent un 500 générique, journalisé côté serveur mais **jamais détaillé au client**. Une stack trace révèle tes chemins, tes versions et tes requêtes SQL, ce qui est précieux pour un attaquant. Même logique pour une config invalide : `env.ts` lève une erreur simple (pas une `ZodError`), pour qu'elle finisse en 500 sans exposer le nom des variables.

`Cache-Control: no-store` sur toutes les réponses : aucun proxy ni cache navigateur ne doit garder une copie, même chiffrée.

---

## 6. Les entrées et la synchronisation (`items/service.ts`)

### 6.1 Isolation entre comptes

Chaque requête SQL contient `WHERE user_id = <id de la session>`. L'id de l'entrée seul ne suffit jamais. C'est la parade contre l'**IDOR** (*Insecure Direct Object Reference*), la faille n°1 du Top 10 OWASP (*Broken Access Control*). Un test crée deux utilisateurs et vérifie que Bob ne peut ni lire, ni modifier, ni supprimer, ni écraser une entrée d'Alice.

On renvoie **404** et non 403 sur l'entrée d'un autre, pour ne pas confirmer qu'elle existe.

### 6.2 Verrou optimiste (*optimistic concurrency control*)

Scénario : ton téléphone et ton PC modifient la même entrée hors ligne, puis synchronisent. Sans précaution, le dernier écrase le premier en silence (*lost update*).

```sql
UPDATE vault_items SET blob = $1, revision = revision + 1
WHERE id = $2 AND user_id = $3 AND revision = $4   -- révision connue du client
```

Si une autre écriture est passée entre-temps, `revision` a changé, aucune ligne n'est mise à jour, et on renvoie **409 Conflict**. Le client devra alors récupérer la version serveur et demander quoi garder. L'atomicité est garantie par PostgreSQL : un `UPDATE` avec condition est indivisible, sans verrou explicite ni transaction longue.

« Optimiste », parce qu'on parie que les conflits sont rares et qu'on ne bloque rien a priori. C'est l'inverse du verrou pessimiste (`SELECT … FOR UPDATE`).

### 6.3 Synchronisation incrémentale et *tombstones*

`GET /api/items?since=T` renvoie tout ce qui a changé depuis T, **y compris les suppressions**. Si on supprimait physiquement la ligne, un appareil hors ligne n'apprendrait jamais que l'entrée a disparu et la recréerait. On garde donc une « pierre tombale » (*tombstone*) : la ligne avec `deleted_at`, mais **le contenu chiffré est effacé** (principe de minimisation des données, RGPD art. 5).

La réponse inclut `serverTime`, que le client réutilisera comme prochain `since`. On utilise l'horloge du serveur plutôt que celle du client, qui peut être décalée.

---

## 7. En-têtes de sécurité

### 7.1 CSP avec nonce (`src/proxy.ts`)

Dans Next.js 16, l'ancien `middleware.ts` s'appelle **`proxy.ts`**. À chaque requête de page, il génère un **nonce** de 128 bits et l'ajoute à la *Content Security Policy*. Seuls les scripts portant ce nonce s'exécutent.

Pour un gestionnaire de mots de passe, c'est **la** protection critique : un XSS pourrait lire ton vault déchiffré en mémoire. Points clés de la politique :

- `'strict-dynamic'` : les scripts chargés par un script de confiance héritent de la confiance (nécessaire pour les chunks Next.js), tandis que les listes d'hôtes sont ignorées ;
- `'wasm-unsafe-eval'` : autorise la compilation WebAssembly (pour Argon2id via hash-wasm) **sans** autoriser `eval()` ;
- `connect-src 'self'` : même si un script malveillant s'exécutait, il ne pourrait pas exfiltrer de données vers un autre domaine ;
- `frame-ancestors 'none'` : interdit d'afficher ton vault dans une iframe (anti-*clickjacking*) ;
- `base-uri 'none'` : empêche un `<base href>` injecté de détourner les URLs relatives.

La page doit être rendue dynamiquement (`await connection()`) : un nonce figé au build serait identique pour tout le monde, donc inutile.

### 7.2 Les autres en-têtes (`next.config.ts`)

- **HSTS** (2 ans, `preload`) : après la première visite, le navigateur refuse tout accès en HTTP. Ça neutralise les attaques de *SSL stripping* sur un Wi-Fi public ;
- `X-Content-Type-Options: nosniff` : le navigateur ne devine pas le type d'un fichier, donc un blob ne peut pas être interprété comme un script ;
- `Referrer-Policy: no-referrer` : l'URL de ton vault ne fuit pas vers les sites où tu cliques ;
- `Cross-Origin-Opener-Policy` : isole la fenêtre des popups d'autres origines.

---

## 8. La stratégie de test

On a écrit des **tests d'intégration**, pas des tests unitaires avec des mocks :

- **PGlite** : un vrai PostgreSQL compilé en WebAssembly, en mémoire. Mêmes migrations SQL qu'en prod, donc mêmes contraintes, mêmes index fonctionnels, même `ON CONFLICT`. Un mock de base n'aurait détecté aucun de ces comportements ;
- les **vrais handlers HTTP** sont appelés avec de vrais objets `Request` (Origin, cookies, Content-Type) ;
- le **vrai noyau crypto** joue le rôle du client.

Le test phare, « Parcours complet zero-knowledge », vérifie que le serveur ne voit jamais `GitHub`, `aagadaz` ou `S3cr3t` en base, et qu'un nouvel appareil retrouve et déchiffre l'entrée à partir du seul mot de passe.

---

## 9. À faire de ton côté avant le déploiement

1. Créer la base : Vercel → Storage → **Neon** (Postgres), ce qui remplit `DATABASE_URL` ;
2. Générer le pepper : `openssl rand -base64 32` → `AUTH_PEPPER` (et le sauvegarder dans un endroit sûr) ;
3. `APP_ORIGIN` = l'URL finale (ex. `https://vault-xxx.vercel.app`) ;
4. Appliquer les migrations : `npm run db:migrate`.

Je pourrai t'accompagner sur ces étapes au moment du déploiement.

**Prochaine étape** : l'interface (création du compte, déverrouillage, liste, recherche, ajout, générateur), avec verrouillage automatique et effacement du presse-papier.
