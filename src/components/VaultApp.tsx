"use client";
import { useVault } from "@/lib/client/useVault";
import { useAutoLock } from "@/lib/client/useAutoLock";
import { AuthScreen } from "./AuthScreen";
import { VaultScreen } from "./VaultScreen";

export function VaultApp() {
  const v = useVault();
  useAutoLock(v.status === "unlocked", v.lock);

  if (v.status === "loading") return <main className="auth"><p className="muted">Chargement…</p></main>;

  if (v.status === "signedOut" || v.status === "locked") {
    return (
      <AuthScreen
        key={v.status}
        mode={v.status === "locked" ? "unlock" : "login"}
        email={v.email}
        onLogin={v.login}
        onTotp={v.finishLogin}
        onRegister={v.register}
        onUnlock={v.unlock}
        onLogout={v.logout}
      />
    );
  }

  return (
    <VaultScreen
      email={v.email}
      items={v.items}
      onLock={v.lock}
      onLogout={v.logout}
      onAdd={v.addItem}
      onUpdate={v.updateItem}
      onDelete={v.deleteItem}
    />
  );
}
