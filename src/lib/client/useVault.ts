"use client";
/**
 * État central de l'application côté client (machine à états).
 *
 *   loading ──▶ signedOut ──login/register──▶ unlocked
 *      │                                       │  ▲
 *      └────────────▶ locked ◀────lock─────────┘  │
 *                       └──────unlock─────────────┘
 *
 * La clé de vault et les entrées déchiffrées ne vivent QUE dans la mémoire
 * de cet onglet (état React). Jamais localStorage, jamais IndexedDB.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import {
  createAccount,
  decryptItem,
  deriveAccountKeys,
  encryptItem,
  unlock as unlockKeys,
  unwrapVaultKey,
  type VaultItem,
} from "@/lib/crypto";
import { ApiError, api, type RemoteItem } from "./api";

export interface DecryptedItem {
  id: string;
  revision: number;
  updatedAt: string;
  data: VaultItem;
}

export type VaultStatus = "loading" | "signedOut" | "locked" | "unlocked";

/** Laisse le navigateur peindre l'écran "Déverrouillage…" avant Argon2id (bloquant). */
const nextFrame = () => new Promise((r) => setTimeout(r, 30));

export function useVault() {
  const [status, setStatus] = useState<VaultStatus>("loading");
  const [email, setEmail] = useState<string>("");
  const [items, setItems] = useState<DecryptedItem[]>([]);
  const keyRef = useRef<CryptoKey | null>(null);
  const syncedAt = useRef<string | undefined>(undefined);

  const decryptAll = async (key: CryptoKey, remote: RemoteItem[]) =>
    Promise.all(
      remote.map(async (r) => ({
        id: r.id,
        revision: r.revision,
        updatedAt: r.updatedAt,
        data: await decryptItem(key, r.id, r.blob),
      })),
    );

  const fullSync = useCallback(async (key: CryptoKey) => {
    const { items: remote, serverTime } = await api.listItems();
    setItems(sortItems(await decryptAll(key, remote)));
    syncedAt.current = serverTime;
  }, []);

  /** Synchro incrémentale : ne rapatrie que ce qui a changé depuis la dernière fois. */
  const sync = useCallback(async () => {
    const key = keyRef.current;
    if (!key || !syncedAt.current) return;
    const { items: changed, serverTime } = await api.listItems(syncedAt.current);
    if (changed.length) {
      const alive = changed.filter((c) => !c.deletedAt);
      const decrypted = await decryptAll(key, alive);
      setItems((prev) => {
        const map = new Map(prev.map((i) => [i.id, i]));
        changed.filter((c) => c.deletedAt).forEach((c) => map.delete(c.id));
        decrypted.forEach((d) => map.set(d.id, d));
        return sortItems([...map.values()]);
      });
    }
    syncedAt.current = serverTime;
  }, []);

  const becomeUnlocked = useCallback(
    async (key: CryptoKey, mail: string) => {
      keyRef.current = key;
      setEmail(mail);
      await fullSync(key);
      setStatus("unlocked");
    },
    [fullSync],
  );

  // Au chargement : a-t-on déjà une session valide (cookie) ?
  useEffect(() => {
    api
      .account()
      .then((a) => {
        setEmail(a.email);
        setStatus("locked");
      })
      .catch(() => setStatus("signedOut"));
  }, []);

  // Resynchronise quand on revient sur l'onglet (ex. modif faite sur le téléphone).
  useEffect(() => {
    if (status !== "unlocked") return;
    const onFocus = () => void sync().catch(() => undefined);
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, [status, sync]);

  const register = async (mail: string, password: string) => {
    await nextFrame();
    const { material, session } = await createAccount(password);
    await api.register({ email: mail, authKey: session.authKey, ...material });
    await becomeUnlocked(session.vaultKey, mail);
  };

  /** Clés dérivées gardées le temps de saisir le code 2FA (évite un 2e Argon2id). */
  const pendingLogin = useRef<{ mail: string; authKey: string; encKey: CryptoKey } | null>(null);

  const login = async (mail: string, password: string) => {
    await nextFrame();
    const pre = await api.prelogin(mail);
    const { authKey, encKey } = await deriveAccountKeys(password, pre.kdfSalt, pre.kdfParams);
    pendingLogin.current = { mail, authKey, encKey };
    await finishLogin();
  };

  const finishLogin = async (totp?: string) => {
    const p = pendingLogin.current;
    if (!p) throw new Error("Aucune connexion en cours");
    try {
      const { wrappedVaultKey } = await api.login(p.mail, p.authKey, totp);
      pendingLogin.current = null;
      await becomeUnlocked(await unwrapVaultKey(p.encKey, wrappedVaultKey), p.mail);
    } catch (err) {
      // On garde les clés uniquement si le serveur attend un code 2FA.
      if (!(err instanceof ApiError && (err.code === "totp_required" || err.code === "invalid_totp"))) {
        pendingLogin.current = null;
      }
      throw err;
    }
  };

  const unlock = async (password: string) => {
    await nextFrame();
    const account = await api.account();
    const { vaultKey } = await unlockKeys(password, account);
    await becomeUnlocked(vaultKey, account.email);
  };

  /** Oublie la clé et le clair. La session serveur reste : seul le mot de passe rouvre. */
  const lock = useCallback(() => {
    keyRef.current = null;
    syncedAt.current = undefined;
    setItems([]);
    setStatus((s) => (s === "unlocked" ? "locked" : s));
  }, []);

  const logout = async () => {
    lock();
    await api.logout().catch(() => undefined);
    setStatus("signedOut");
  };

  const requireKey = () => {
    if (!keyRef.current) throw new Error("Vault verrouillé");
    return keyRef.current;
  };

  /** Une session expirée pendant l'utilisation renvoie à l'écran de connexion. */
  const guard = async <T,>(fn: () => Promise<T>): Promise<T> => {
    try {
      return await fn();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        lock();
        setStatus("signedOut");
      }
      if (err instanceof ApiError && err.code === "revision_conflict" && keyRef.current) {
        await fullSync(keyRef.current);
      }
      throw err;
    }
  };

  const addItem = (data: VaultItem) =>
    guard(async () => {
      const key = requireKey();
      const id = crypto.randomUUID(); // l'id existe AVANT le chiffrement : il sert d'AAD
      const created = await api.createItem(id, await encryptItem(key, id, data));
      setItems((prev) => sortItems([...prev, { id, revision: created.revision, updatedAt: created.updatedAt, data }]));
      return id;
    });

  const updateItem = (item: DecryptedItem, data: VaultItem) =>
    guard(async () => {
      const key = requireKey();
      const updated = await api.updateItem(item.id, await encryptItem(key, item.id, data), item.revision);
      setItems((prev) =>
        sortItems(prev.map((i) => (i.id === item.id ? { ...i, data, revision: updated.revision, updatedAt: updated.updatedAt } : i))),
      );
    });

  const deleteItem = (id: string) =>
    guard(async () => {
      await api.deleteItem(id);
      setItems((prev) => prev.filter((i) => i.id !== id));
    });

  return { status, email, items, register, login, finishLogin, unlock, lock, logout, addItem, updateItem, deleteItem, sync };
}

function sortItems(list: DecryptedItem[]) {
  return list.sort((a, b) => a.data.name.localeCompare(b.data.name, "fr", { sensitivity: "base" }));
}
