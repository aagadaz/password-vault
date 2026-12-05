"use client";
import { useState, type FormEvent } from "react";
import type { VaultItem } from "@/lib/crypto/items";
import { errorMessage } from "@/lib/client/api";
import { PasswordGenerator } from "./PasswordGenerator";

interface Props {
  initial?: VaultItem;
  onSave: (item: VaultItem) => Promise<void>;
  onCancel: () => void;
}

export function ItemEditor({ initial, onSave, onCancel }: Props) {
  const [item, setItem] = useState<VaultItem>(initial ?? { name: "" });
  const [showPassword, setShowPassword] = useState(false);
  const [showGenerator, setShowGenerator] = useState(!initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const set = (k: keyof VaultItem) => (e: { target: { value: string } }) => setItem({ ...item, [k]: e.target.value });

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      // On retire les champs vides pour ne pas chiffrer de bruit inutile.
      const clean = Object.fromEntries(Object.entries(item).filter(([, v]) => v !== "" && v !== undefined)) as VaultItem;
      await onSave(clean);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="editor" onSubmit={submit}>
      <h2>{initial ? "Modifier" : "Nouvelle entrée"}</h2>
      <label>
        Nom
        <input required maxLength={200} value={item.name} onChange={set("name")} placeholder="GitHub" autoFocus />
      </label>
      <label>
        URL
        <input type="url" maxLength={2000} value={item.url ?? ""} onChange={set("url")} placeholder="https://github.com" />
      </label>
      <label>
        Identifiant
        <input maxLength={500} value={item.username ?? ""} onChange={set("username")} autoComplete="off" />
      </label>
      <label>
        Mot de passe
        <div className="row">
          <input
            type={showPassword ? "text" : "password"}
            maxLength={1000}
            value={item.password ?? ""}
            onChange={set("password")}
            autoComplete="new-password"
            className="grow mono"
          />
          <button type="button" onClick={() => setShowPassword((s) => !s)}>{showPassword ? "Masquer" : "Voir"}</button>
          <button type="button" onClick={() => setShowGenerator((s) => !s)}>Générer</button>
        </div>
      </label>
      {showGenerator && (
        <PasswordGenerator onUse={(p) => { setItem({ ...item, password: p }); setShowGenerator(false); setShowPassword(true); }} />
      )}
      <label>
        Notes
        <textarea rows={4} maxLength={10_000} value={item.notes ?? ""} onChange={set("notes")} />
      </label>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="row">
        <button type="button" onClick={onCancel}>Annuler</button>
        <button className="primary" disabled={busy}>{busy ? "Chiffrement…" : "Enregistrer"}</button>
      </div>
    </form>
  );
}
