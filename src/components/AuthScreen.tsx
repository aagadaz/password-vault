"use client";
import { useState, type FormEvent } from "react";
import { ApiError, errorMessage } from "@/lib/client/api";

type Mode = "login" | "register" | "unlock";

interface Props {
  mode: Mode;
  email?: string;
  onLogin: (email: string, password: string) => Promise<void>;
  onTotp: (code: string) => Promise<void>;
  onRegister: (email: string, password: string) => Promise<void>;
  onUnlock: (password: string) => Promise<void>;
  onLogout: () => Promise<void>;
}

const MIN_MASTER_LENGTH = 12;

export function AuthScreen({ mode: initialMode, email: knownEmail, onLogin, onTotp, onRegister, onUnlock, onLogout }: Props) {
  const [mode, setMode] = useState<Mode>(initialMode);
  const [email, setEmail] = useState(knownEmail ?? "");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [needTotp, setNeedTotp] = useState(false);
  const [totp, setTotp] = useState("");

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (mode === "register") {
      if (password.length < MIN_MASTER_LENGTH) return setError(`Au moins ${MIN_MASTER_LENGTH} caractères. Une phrase de 5 ou 6 mots est idéale.`);
      if (password !== confirm) return setError("Les deux mots de passe ne correspondent pas.");
    }
    setBusy(true);
    try {
      if (mode === "login" && needTotp) await onTotp(totp.trim());
      else if (mode === "login") await onLogin(email.trim(), password);
      else if (mode === "register") await onRegister(email.trim(), password);
      else await onUnlock(password);
    } catch (err) {
      if (err instanceof ApiError && (err.code === "totp_required" || err.code === "invalid_totp")) {
        setNeedTotp(true);
        setTotp("");
        if (err.code === "invalid_totp") setError(errorMessage(err));
      } else {
        setError(errorMessage(err));
        setPassword("");
        setNeedTotp(false);
      }
    } finally {
      setBusy(false);
    }
  };

  const title = { login: "Connexion", register: "Créer ton vault", unlock: "Vault verrouillé" }[mode];

  return (
    <main className="auth">
      <form className="card auth-card" onSubmit={submit}>
        <div className="logo" aria-hidden>🔐</div>
        <h1>{title}</h1>
        {mode === "unlock" ? (
          <p className="muted">{knownEmail}</p>
        ) : (
          <label>
            Email
            <input type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
          </label>
        )}
        <label>
          Mot de passe maître
          <input
            type="password"
            autoComplete={mode === "register" ? "new-password" : "current-password"}
            required
            autoFocus
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </label>
        {needTotp && (
          <label>
            Code de vérification (ou code de secours)
            <input
              inputMode="numeric"
              autoComplete="one-time-code"
              autoFocus
              required
              maxLength={9}
              value={totp}
              onChange={(e) => setTotp(e.target.value)}
              placeholder="123456"
            />
          </label>
        )}
        {mode === "register" && (
          <>
            <label>
              Confirmation
              <input type="password" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} />
            </label>
            <p className="warning">
              Ce mot de passe n'est stocké nulle part et ne peut pas être réinitialisé. Si tu l'oublies, ton vault est
              perdu. Note-le sur papier et range-le en lieu sûr.
            </p>
          </>
        )}
        {error && <p className="error" role="alert">{error}</p>}
        <button className="primary" disabled={busy}>
          {busy ? "Dérivation de la clé…" : mode === "register" ? "Créer le vault" : mode === "login" ? (needTotp ? "Valider le code" : "Se connecter") : "Déverrouiller"}
        </button>
        {mode === "login" && (
          <button type="button" className="link" onClick={() => { setMode("register"); setError(null); }}>
            Première fois ? Créer le vault
          </button>
        )}
        {mode === "register" && (
          <button type="button" className="link" onClick={() => { setMode("login"); setError(null); }}>
            J'ai déjà un compte
          </button>
        )}
        {mode === "unlock" && (
          <button type="button" className="link" onClick={() => void onLogout()}>
            Se déconnecter
          </button>
        )}
      </form>
    </main>
  );
}
