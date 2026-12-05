"use client";
import { useMemo, useState } from "react";
import type { DecryptedItem } from "@/lib/client/useVault";
import type { VaultItem } from "@/lib/crypto/items";
import { ItemDetail } from "./ItemDetail";
import { ItemEditor } from "./ItemEditor";
import { SecurityPanel } from "./SecurityPanel";

interface Props {
  email: string;
  items: DecryptedItem[];
  onLock: () => void;
  onLogout: () => Promise<void>;
  onAdd: (item: VaultItem) => Promise<string>;
  onUpdate: (item: DecryptedItem, data: VaultItem) => Promise<void>;
  onDelete: (id: string) => Promise<void>;
}

type Panel = { kind: "none" } | { kind: "view"; id: string } | { kind: "edit"; id: string } | { kind: "new" } | { kind: "security" };

export function VaultScreen({ email, items, onLock, onLogout, onAdd, onUpdate, onDelete }: Props) {
  const [query, setQuery] = useState("");
  const [panel, setPanel] = useState<Panel>({ kind: "none" });

  // Recherche 100 % locale : le serveur ne voit que du chiffré, il ne PEUT pas chercher.
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(({ data }) =>
      [data.name, data.url, data.username].some((f) => f?.toLowerCase().includes(q)),
    );
  }, [items, query]);

  const current = panel.kind === "view" || panel.kind === "edit" ? items.find((i) => i.id === panel.id) : undefined;
  const panelOpen = panel.kind !== "none";

  return (
    <div className="vault">
      <header className="topbar">
        <strong>🔐 Vault</strong>
        <span className="muted small hide-mobile">{email}</span>
        <div className="row">
          <button onClick={() => setPanel({ kind: "security" })}>Sécurité</button>
          <button onClick={onLock} title="Verrouiller">Verrouiller</button>
          <button className="link" onClick={() => void onLogout()}>Déconnexion</button>
        </div>
      </header>

      <div className={`layout${panelOpen ? " panel-open" : ""}`}>
        <aside className="list-pane">
          <div className="row">
            <input
              className="grow"
              type="search"
              placeholder={`Rechercher parmi ${items.length} entrée${items.length > 1 ? "s" : ""}`}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <button className="primary" onClick={() => setPanel({ kind: "new" })}>+ Ajouter</button>
          </div>
          {items.length === 0 ? (
            <p className="empty">Ton vault est vide. Ajoute ton premier compte avec « + Ajouter ».</p>
          ) : (
            <ul className="items">
              {filtered.map((i) => (
                <li key={i.id}>
                  <button
                    className={`item${current?.id === i.id ? " active" : ""}`}
                    onClick={() => setPanel({ kind: "view", id: i.id })}
                  >
                    <span className="avatar" aria-hidden>{i.data.name.charAt(0).toUpperCase()}</span>
                    <span className="item-text">
                      <span className="item-name">{i.data.name}</span>
                      <span className="muted small">{i.data.username ?? i.data.url ?? ""}</span>
                    </span>
                  </button>
                </li>
              ))}
              {filtered.length === 0 && <p className="empty">Aucun résultat.</p>}
            </ul>
          )}
        </aside>

        <main className="panel">
          {panel.kind === "new" && (
            <ItemEditor
              onCancel={() => setPanel({ kind: "none" })}
              onSave={async (data) => setPanel({ kind: "view", id: await onAdd(data) })}
            />
          )}
          {panel.kind === "edit" && current && (
            <ItemEditor
              initial={current.data}
              onCancel={() => setPanel({ kind: "view", id: current.id })}
              onSave={async (data) => {
                await onUpdate(current, data);
                setPanel({ kind: "view", id: current.id });
              }}
            />
          )}
          {panel.kind === "view" && current && (
            <ItemDetail
              key={current.id}
              item={current}
              onBack={() => setPanel({ kind: "none" })}
              onEdit={() => setPanel({ kind: "edit", id: current.id })}
              onDelete={async () => {
                await onDelete(current.id);
                setPanel({ kind: "none" });
              }}
            />
          )}
          {panel.kind === "security" && <SecurityPanel onBack={() => setPanel({ kind: "none" })} />}
          {panel.kind === "none" && <p className="empty hide-mobile">Sélectionne une entrée.</p>}
        </main>
      </div>
    </div>
  );
}
