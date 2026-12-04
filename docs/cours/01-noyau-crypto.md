# Cours 01 : le noyau cryptographique du vault

> Fichiers : `src/lib/crypto/*` · 16 tests (`npm test`) · typecheck strict OK

Ce module est le cœur du système : tout ce qui touche à un secret passe par lui, et il ne s'exécute **que dans le navigateur**. Le serveur ne recevra jamais que du chiffré et une preuve d'authentification. C'est ce qu'on appelle une architecture **zero-knowledge** (ou « chiffrement de bout en bout côté client »).

---

## 1. Le problème à résoudre

Un humain retient un mot de passe de faible entropie (disons 40 à 60 bits). AES-256 a besoin d'une clé de 256 bits **uniformément aléatoire**. Il faut donc un pont entre les deux, et ce pont doit être :

1. **déterministe** : le même mot de passe redonne la même clé, sur ton PC comme sur ton téléphone ;
2. **lent et coûteux** pour un attaquant qui a volé la base et essaie des milliards de mots de passe ;
3. **unique par utilisateur** : deux personnes avec le même mot de passe n'obtiennent pas la même clé.

On y répond avec une **fonction de dérivation de clé (KDF)** à mémoire dure : Argon2id.

---

## 2. `kdf.ts` : du mot de passe aux clés

### 2.1 Argon2id

Argon2 a gagné la *Password Hashing Competition* (2015) et est normalisé dans la **RFC 9106**. La variante `id` combine :

- **Argon2i** (accès mémoire indépendants des données) pour résister aux attaques par canaux auxiliaires (cache timing) ;
- **Argon2d** (accès dépendants des données) pour résister au compromis temps/mémoire sur GPU et ASIC.

Les trois paramètres :

| Paramètre | Valeur | Rôle |
|---|---|---|
| `memoryKiB` | 65 536 (64 Mio) | Chaque essai exige 64 Mio de RAM. Un GPU à 24 Go ne peut faire tourner que ~370 essais en parallèle au lieu de dizaines de milliers avec SHA-256. C'est **le** paramètre qui tue le bruteforce matériel. |
| `iterations` | 3 | Nombre de passes sur la mémoire : multiplie le temps de calcul. |
| `parallelism` | 1 | Nombre de voies. 1 est le plus portable (WebAssembly sur mobile est mono-thread). |

OWASP recommande au minimum m = 19 Mio, t = 2. On est au-dessus, pour environ 0,5 s sur un téléphone récent : imperceptible pour toi, ruineux pour un attaquant.

**Le sel** (16 octets aléatoires, stocké en clair sur le serveur) n'est pas un secret. Il garantit que la même entrée produit des clés différentes pour chaque compte et rend inutiles les tables précalculées (*rainbow tables*). Il est régénéré à chaque changement de mot de passe.

**Les paramètres sont stockés avec le compte** (`AccountKeyMaterial.kdfParams`). C'est un choix d'ingénierie important : le jour où on voudra passer à 128 Mio, les anciens comptes resteront déchiffrables et on les migrera à la prochaine connexion.

### 2.2 Normalisation Unicode NFKC

Le caractère « é » peut s'écrire `U+00E9` (précomposé) ou `e + U+0301` (accent combinant). macOS, Windows et Android ne produisent pas toujours la même forme. Sans normalisation, le même mot de passe donnerait deux clés différentes et tu serais **définitivement** bloqué hors de ton vault sur un appareil. `password.normalize("NFKC")` ramène tout à une forme canonique (c'est ce que recommande la RFC 8265 pour les mots de passe). Un test le vérifie.

### 2.3 HKDF : une clé maître, deux usages

Principe fondamental : **une clé = un usage**. Si la même clé servait à s'authentifier auprès du serveur ET à chiffrer, le serveur (qui voit la preuve d'authentification) détiendrait de quoi déchiffrer.

On applique donc **HKDF-SHA-256** (RFC 5869) à la clé maître avec deux étiquettes `info` différentes :

- `"vault/v1/auth-key"` → **authKey** (32 octets) : envoyée au serveur, qui la re-hachera avant de la stocker (prochaine étape). Le serveur peut vérifier qu'on la connaît, mais ne peut rien en tirer : HKDF est à sens unique, impossible de remonter à la clé maître puis à encKey.
- `"vault/v1/enc-key"` → **encKey** : importée directement comme `CryptoKey` AES-GCM **non extractable**. Ses octets ne sont jamais visibles par le JavaScript, même par un script malveillant injecté (il pourrait l'*utiliser* tant que la page est ouverte, mais pas l'exfiltrer).

Le `v1` dans les étiquettes est une **séparation de domaine versionnée** : si on change un jour le schéma, les nouvelles clés seront cryptographiquement indépendantes des anciennes.

Pourquoi un sel HKDF vide ? HKDF a deux phases, *extract* (concentrer l'entropie d'une source non uniforme) et *expand*. La sortie d'Argon2id est déjà uniforme, donc le sel n'apporte rien ici : la RFC 5869 l'autorise explicitement.

---

## 3. `aead.ts` : chiffrement authentifié AES-256-GCM

**AEAD** = *Authenticated Encryption with Associated Data*. Un seul appel garantit :

- la **confidentialité** (AES-256 en mode compteur) ;
- l'**intégrité et l'authenticité** (tag GHASH de 128 bits). Si un attaquant modifie un seul bit en base, le déchiffrement échoue au lieu de rendre des données corrompues. Un test inverse un bit et vérifie le rejet.

### 3.1 L'IV (nonce) : la règle d'or

GCM exige un IV de 96 bits **jamais réutilisé avec la même clé**. Une réutilisation est catastrophique : le flux de clé étant identique, `C1 ⊕ C2 = P1 ⊕ P2`, et pire, l'attaquant peut retrouver la clé d'authentification H et **forger** des messages (« attaque interdite » de Joux). On tire donc 12 octets aléatoires à chaque chiffrement via `crypto.getRandomValues` (le CSPRNG du système, jamais `Math.random`). La probabilité de collision reste négligeable tant qu'on chiffre moins de 2³² messages par clé, ce qui nous laisse une marge de plusieurs milliards de modifications.

### 3.2 L'AAD : lier le chiffré à son contexte

Les données associées sont authentifiées mais pas chiffrées. On s'en sert pour lier chaque blob à son **contexte** :

- la clé de vault emballée utilise l'AAD `"vault/v1/vault-key"` ;
- chaque entrée utilise `"vault/v1/item/<id>"`.

Pourquoi ? Imagine un serveur malveillant qui échange en base le blob de « Gmail » avec celui de « Banque ». Sans AAD, chacun se déchiffrerait parfaitement sous la mauvaise étiquette. Avec l'AAD, le tag ne correspond plus et le déchiffrement échoue. C'est la défense contre les **attaques par substitution**. Un test le vérifie.

### 3.3 Le format `EncryptedBlob`

```json
{ "v": 1, "iv": "base64…", "ct": "base64…" }
```

Le champ `v` est une **agilité cryptographique** : si un jour on passe à XChaCha20-Poly1305 ou à un algorithme post-quantique, les anciens blobs restent lisibles et on sait lesquels migrer.

### 3.4 Messages d'erreur volontairement vagues

`DecryptionError` dit « clé incorrecte ou données altérées » sans préciser. Distinguer les deux cas fournirait un **oracle** à un attaquant.

---

## 4. `vault-keys.ts` : la hiérarchie de clés (*key wrapping*)

```
mot de passe ─Argon2id─▶ clé maître ─HKDF─▶ encKey ─AES-GCM─▶ [clé de vault emballée]  (stockée)
                                                                      │ déballage
                                                                      ▼
                                                         clé de vault ─AES-GCM─▶ entrées
```

La **clé de vault** est 256 bits purement aléatoires, générée à l'inscription. C'est elle qui chiffre les entrées. Elle n'est jamais stockée en clair : seule sa version chiffrée par encKey l'est.

Avantages de cette indirection (la même que chez Bitwarden ou 1Password) :

1. **Changement de mot de passe en O(1)** : on déballe la clé de vault avec l'ancien mot de passe et on la ré-emballe avec le nouveau. On ne re-chiffre pas les centaines d'entrées. Un test vérifie que les anciennes entrées restent lisibles et que l'ancien mot de passe ne marche plus.
2. **La clé des données est de qualité maximale** : aléatoire, indépendante du mot de passe.
3. **Extensible** : plus tard, on pourra emballer la même clé de vault avec une clé de récupération ou une passkey.

**Vérifier le mot de passe sans le stocker** : dans `unlock`, si le mot de passe est faux, encKey est fausse, le tag GCM de la clé emballée ne correspond pas, et on obtient `DecryptionError`. Pas besoin de stocker un « hash de vérification » côté client.

**`fill(0)`** : on écrase les tableaux contenant des clés brutes dès qu'ils ne servent plus. En JavaScript, c'est du *best effort* : le ramasse-miettes peut avoir copié la mémoire ailleurs. C'est pour ça qu'on importe au plus vite les clés en `CryptoKey` non extractables, dont les octets vivent hors du tas JS.

---

## 5. `items.ts` : les entrées

Tout est chiffré, **y compris le nom du site et l'URL**. Le serveur ne sait même pas quels comptes tu possèdes. Il ne voit qu'un identifiant, des dates et un blob. L'objet est sérialisé en JSON puis chiffré avec l'AAD liée à son id.

Compromis assumé : la recherche se fera côté client, après déchiffrement. Pour quelques centaines d'entrées, c'est instantané.

---

## 6. `generator.ts` : un générateur sans biais

Erreur classique : `alphabet[byte % n]`. Avec 256 valeurs possibles et un alphabet de 80 caractères, 256 = 3 × 80 + 16 : les 16 premiers caractères sortent 4 fois sur 256, les autres 3 fois. C'est le **biais modulo**.

Solution : **échantillonnage par rejet**. On rejette les octets ≥ 240 (le plus grand multiple de 80 ≤ 256) et on retire. La distribution devient parfaitement uniforme.

Ensuite :
- on garantit au moins un caractère de chaque famille choisie (beaucoup de sites l'exigent) ;
- on mélange avec **Fisher-Yates** (lui aussi via `randomIndex`) pour que ces caractères obligatoires ne soient pas toujours au début ;
- on retire les caractères ambigus (`l`, `1`, `I`, `O`, `0`) pour pouvoir recopier un mot de passe à la main.

**Entropie** = longueur × log₂(taille de l'alphabet). 20 caractères sur ~80 symboles ≈ 126 bits : hors de portée de tout bruteforce imaginable.

---

## 7. `encoding.ts` : les utilitaires

- **base64** pour stocker du binaire en JSON ou en colonne TEXT ;
- `TextDecoder` en mode `fatal: true` : un UTF-8 invalide lève une erreur au lieu d'insérer silencieusement des `�` ;
- `constantTimeEqual` : une comparaison qui s'arrête au premier octet différent laisse fuir, par le temps de réponse, combien d'octets sont corrects. Celle-ci parcourt toujours tout le tableau (on s'en servira côté serveur) ;
- le type `Bytes = Uint8Array<ArrayBuffer>` : depuis TypeScript 5.7, `Uint8Array` est générique sur son buffer, et WebCrypto refuse un `SharedArrayBuffer`. Ce type rend la contrainte explicite et le compilateur la vérifie.

---

## 8. La stratégie de test

| Test | Ce qu'il prouve |
|---|---|
| Vecteur Argon2id | Notre sortie est identique à **libargon2** (implémentation de référence, via argon2-cffi). On ne fait jamais confiance à une seule implémentation crypto. |
| Normalisation Unicode | Pas de verrouillage accidentel entre appareils |
| IV uniques sur 100 chiffrements | Pas de réutilisation de nonce |
| Bit inversé, AAD différente, id échangé | L'intégrité et la défense contre la substitution fonctionnent |
| Mauvais mot de passe | Il est rejeté |
| Clé non extractable | `exportKey` échoue vraiment |
| Matériel stocké | Le JSON envoyé au serveur ne contient ni le mot de passe ni l'authKey |
| Changement de mot de passe | Les entrées survivent, l'ancien mot de passe est révoqué |
| Paramètres de production | 64 Mio fonctionnent réellement |

Les tests utilisent des paramètres Argon2 allégés (1 Mio) pour rester rapides, sauf un qui valide les paramètres de prod.

---

## 9. Ce que ce module ne protège PAS (à garder en tête)

- Un JavaScript **modifié** servi par le serveur pourrait capturer le mot de passe à la frappe. Parades à venir : CSP stricte, dépendances minimales et figées (`--save-exact`, une seule dépendance runtime ici : `hash-wasm`), 2FA sur GitHub et Vercel.
- Un appareil compromis (keylogger). Aucun gestionnaire n'y résiste.
- Un mot de passe maître faible. Argon2id ralentit l'attaque, il ne la rend pas impossible. Vise une phrase de passe de 5 à 6 mots aléatoires.

**Prochaine étape** : le serveur. Schéma PostgreSQL, re-hachage de l'authKey, sessions, et API REST des entrées.
