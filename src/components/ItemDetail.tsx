"use client";
import { useState, type ReactNode } from "react";
import { copySecret, CLIPBOARD_CLEAR_MS } from "@/lib/client/clipboard";
import { errorMessage } from "@/lib/client/api";
import type { DecryptedItem } from "@/lib/client/useVault";

interface Props {
  item: DecryptedItem;
  onEdit: () => void;
  onDelete: () => Promise<void>;
  onBack: () => void;
}

/** N'autorise que http(s) : une URL "javascript:" stockée ne doit jamais devenir un lien cliquable. */
function safeHref(url?: string) {
  if (!url) return undefined;
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : undefined;
  } catch {
    return undefined;
  }
}

export function ItemDetail({ item, onEdit, onDelete, onBack }: Props) {
  const [reveal, setReveal] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { data } = item;
  const href = safeHref(data.url);

  const copy = async (label: string, value: string) => {
    try {
      await copySecret(value);
      setCopied(label);
      setTimeout(() => setCopied(null), 2000);
    } catch {
      setError("Impossible d'accéder au presse-papier.");
    }
  };

  return (
    <section className="detail">
      <button className="link back" onClick={onBack}>← Retour</button>
      <h2>{data.name}</h2>
      {href && (
        <a href={href} target="_blank" rel="noopener noreferrer" className="muted">{data.url}</a>
      )}
      {data.username && (
        <Field label="Identifiant" value={data.username} onCopy={() => copy("Identifiant", data.username!)} />
      )}
      {data.password && (
        <Field
          label="Mot de passe"
          value={reveal ? data.password : "••••••••••••"}
          mono
          onCopy={() => copy("Mot de passe", data.password!)}
          extra={<button onClick={() => setReveal((r) => !r)}>{reveal ? "Masquer" : "Voir"}</button>}
        />
      )}
      {data.notes && (
        <div className="field">
          <span className="field-label">Notes</span>
          <p className="notes">{data.notes}</p>
        </div>
      )}
      {copied && (
        <p className="toast" role="status">
          {copied} copié. Effacé du presse-papier dans {CLIPBOARD_CLEAR_MS / 1000} s.
        </p>
      )}
      {error && <p className="error" role="alert">{error}</p>}
      <div className="row">
        <button onClick={onEdit}>Modifier</button>
        {confirmDelete ? (
          <button
            className="danger"
            onClick={() => onDelete().catch((e) => setError(errorMessage(e)))}
          >
            Confirmer la suppression
          </button>
        ) : (
          <button className="danger-outline" onClick={() => setConfirmDelete(true)}>Supprimer</button>
        )}
      </div>
      <p className="muted small">Modifié le {new Date(item.updatedAt).toLocaleString("fr-FR")}</p>
    </section>
  );
}

function Field({ label, value, onCopy, mono, extra }: { label: string; value: string; onCopy: () => void; mono?: boolean; extra?: ReactNode }) {
  return (
    <div className="field">
      <span className="field-label">{label}</span>
      <div className="row">
        <span className={`grow value${mono ? " mono" : ""}`}>{value}</span>
        {extra}
        <button onClick={onCopy}>Copier</button>
      </div>
    </div>
  );
}
