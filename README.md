# Vault

Gestionnaire de mots de passe personnel, chiffré de bout en bout (zero-knowledge).
Next.js 16 · PostgreSQL (Drizzle) · Argon2id + HKDF + AES-256-GCM · 2FA TOTP · PWA

Le serveur ne voit jamais ni ton mot de passe maître ni tes données en clair.
Les cours détaillés de chaque étape sont dans [`docs/cours/`](docs/cours/).

## Développement

```bash
cp .env.example .env.local   # remplir DATABASE_URL, AUTH_PEPPER (openssl rand -base64 32), APP_ORIGIN
npm install
npm run db:migrate
npm run dev
```

`npm test` · `npm run typecheck` · `npm run build`

## Déploiement (Vercel)

Variables : `DATABASE_URL` (fournie par l'intégration Neon), `AUTH_PEPPER`, `APP_ORIGIN`.
Les migrations s'appliquent automatiquement au build (`vercel-build`).
**Ne jamais changer `AUTH_PEPPER` une fois le compte créé.**
