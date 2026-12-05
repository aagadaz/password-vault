/**
 * Client HTTP minimal pour notre API. Uniquement same-origin, uniquement JSON.
 */
import type { EncryptedBlob } from "@/lib/crypto/aead";
import type { KdfParams } from "@/lib/crypto/kdf";

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    public until?: string,
  ) {
    super(code);
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    cache: "no-store",
    headers: body !== undefined ? { "content-type": "application/json" } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, data.error ?? "network", data.until);
  return data as T;
}

export interface RemoteItem {
  id: string;
  blob: EncryptedBlob;
  revision: number;
  updatedAt: string;
  deletedAt: string | null;
}

export interface Account {
  email: string;
  kdfSalt: string;
  kdfParams: KdfParams;
  wrappedVaultKey: EncryptedBlob;
}

export const api = {
  prelogin: (email: string) =>
    request<{ kdfSalt: string; kdfParams: KdfParams }>("POST", "/api/auth/prelogin", { email }),
  register: (body: Omit<Account, "email"> & { email: string; authKey: string }) =>
    request<{ ok: true }>("POST", "/api/auth/register", body),
  login: (email: string, authKey: string, totp?: string) =>
    request<{ wrappedVaultKey: EncryptedBlob }>("POST", "/api/auth/login", { email, authKey, ...(totp ? { totp } : {}) }),
  logout: () => request<{ ok: true }>("POST", "/api/auth/logout", {}),
  account: () => request<Account>("GET", "/api/account"),
  changePassword: (body: { currentAuthKey: string; newAuthKey: string } & Omit<Account, "email">) =>
    request<{ ok: true }>("POST", "/api/account/password", body),
  twoFactorStatus: () => request<{ enabled: boolean; recoveryCodesLeft: number }>("GET", "/api/account/2fa"),
  twoFactorSetup: () => request<{ secret: string; uri: string }>("POST", "/api/account/2fa/setup", {}),
  twoFactorEnable: (code: string) => request<{ recoveryCodes: string[] }>("POST", "/api/account/2fa/enable", { code }),
  twoFactorDisable: (authKey: string, code: string) =>
    request<{ ok: true }>("POST", "/api/account/2fa/disable", { authKey, code }),
  listItems: (since?: string) =>
    request<{ items: RemoteItem[]; serverTime: string }>(
      "GET",
      since ? `/api/items?since=${encodeURIComponent(since)}` : "/api/items",
    ),
  createItem: (id: string, blob: EncryptedBlob) => request<RemoteItem>("POST", "/api/items", { id, blob }),
  updateItem: (id: string, blob: EncryptedBlob, revision: number) =>
    request<RemoteItem>("PUT", `/api/items/${id}`, { blob, revision }),
  deleteItem: (id: string) => request<void>("DELETE", `/api/items/${id}`),
};

/** Messages d'erreur lisibles pour l'utilisateur. */
export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    switch (err.code) {
      case "invalid_credentials":
        return "Email ou mot de passe maître incorrect.";
      case "account_locked":
        return `Trop de tentatives. Réessaie après ${err.until ? new Date(err.until).toLocaleTimeString("fr-FR") : "quelques minutes"}.`;
      case "registration_closed":
        return "Un compte existe déjà sur ce vault. Connecte-toi.";
      case "email_taken":
        return "Cet email est déjà utilisé.";
      case "revision_conflict":
        return "Cette entrée a été modifiée sur un autre appareil. La liste a été rechargée, refais ta modification.";
      case "invalid_totp":
        return "Code de vérification incorrect ou déjà utilisé.";
      case "totp_required":
        return "Entre le code de ton application d'authentification.";
      case "unauthenticated":
        return "Session expirée, reconnecte-toi.";
      default:
        return `Erreur serveur (${err.code}).`;
    }
  }
  if (err instanceof Error && err.name === "DecryptionError") return "Mot de passe maître incorrect.";
  return "Erreur réseau. Vérifie ta connexion.";
}
