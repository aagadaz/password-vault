"use client";
/**
 * Réglages de sécurité : double authentification et changement du mot de passe maître.
 */
import { useEffect, useState, type FormEvent } from "react";
import { renderSVG } from "uqr";
import { changeMasterPassword, deriveAccountKeys } from "@/lib/crypto";
import { api, errorMessage } from "@/lib/client/api";

export function SecurityPanel({ onBack }: { onBack: () => void }) {
  return (
    <section className="detail">
      <button className="link back" onClick={onBack}>← Retour</button>
      <h2>Sécurité</h2>
      <TwoFactor />
      <ChangePassword />
    </section>
  );
}

function TwoFactor() {
  const [status, setStatus] = useState<{ enabled: boolean; recoveryCodesLeft: number } | null>(null);
  const [setup, setSetup] = useState<{ secret: string; qr: string } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refresh = () => api.twoFactorStatus().then(setStatus).catch((e) => setError(errorMessage(e)));
  useEffect(() => void refresh(), []);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const start = () =>
    run(async () => {
      const { secret, uri } = await api.twoFactorSetup();
      // QR généré localement en SVG : le secret ne part vers aucun service tiers.
      const qr = `data:image/svg+xml;base64,${btoa(renderSVG(uri, { border: 2 }))}`;
      setSetup({ secret, qr });
    });

  const confirm = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      const { recoveryCodes } = await api.twoFactorEnable(code.trim());
      setCodes(recoveryCodes);
      setSetup(null);
      setCode("");
      await refresh();
    });
  };

  const disable = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      const account = await api.account();
      const { authKey } = await deriveAccountKeys(password, account.kdfSalt, account.kdfParams);
      await api.twoFactorDisable(authKey, code.trim());
      setPassword("");
      setCode("");
      await refresh();
    });
  };

  return (
    <div className="field">
      <span className="field-label">Double authentification (TOTP)</span>
      {status === null ? (
        <p className="muted">Chargement…</p>
      ) : codes ? (
        <>
          <p className="toast">2FA activée.</p>
          <p className="warning">
            Voici tes codes de secours. Chacun ne marche qu'une fois. Ils ne seront plus jamais affichés : imprime-les ou
            recopie-les dans un endroit sûr, PAS dans ce vault.
          </p>
          <code className="generated codes">{codes.join("\n")}</code>
          <button onClick={() => setCodes(null)}>Je les ai sauvegardés</button>
        </>
      ) : status.enabled ? (
        <form className="stack" onSubmit={disable}>
          <p className="toast">Activée · {status.recoveryCodesLeft} code(s) de secours restant(s)</p>
          <p className="muted small">Pour la désactiver, confirme ton mot de passe maître et un code.</p>
          <input type="password" placeholder="Mot de passe maître" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
          <input placeholder="Code ou code de secours" required maxLength={9} value={code} onChange={(e) => setCode(e.target.value)} />
          <button className="danger-outline" disabled={busy}>Désactiver la 2FA</button>
        </form>
      ) : setup ? (
        <form className="stack" onSubmit={confirm}>
          <p className="muted small">
            Scanne ce QR code avec ton application (Aegis, Google Authenticator, 1Password…), puis entre le code affiché.
          </p>
          <img className="qr" src={setup.qr} alt="QR code de configuration 2FA" width={200} height={200} />
          <p className="muted small">
            Ou saisis la clé : <code className="mono">{setup.secret.match(/.{1,4}/g)?.join(" ")}</code>
          </p>
          <input inputMode="numeric" autoComplete="one-time-code" placeholder="123456" required maxLength={6} value={code} onChange={(e) => setCode(e.target.value)} />
          <button className="primary" disabled={busy}>Activer</button>
        </form>
      ) : (
        <>
          <p className="muted small">
            Désactivée. Avec la 2FA, même quelqu'un qui connaît ton mot de passe maître ne peut pas se connecter sans ton
            téléphone.
          </p>
          <button className="primary" onClick={() => void start()} disabled={busy}>Activer la 2FA</button>
        </>
      )}
      {error && <p className="error" role="alert">{error}</p>}
    </div>
  );
}

function ChangePassword() {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (next.length < 12) return setMsg({ ok: false, text: "Au moins 12 caractères." });
    if (next !== confirm) return setMsg({ ok: false, text: "Les deux nouveaux mots de passe diffèrent." });
    setBusy(true);
    setMsg(null);
    try {
      const account = await api.account();
      const { authKey: currentAuthKey } = await deriveAccountKeys(current, account.kdfSalt, account.kdfParams);
      // Ré-emballe la MÊME clé de vault : aucune entrée n'est re-chiffrée.
      const { material, newAuthKey } = await changeMasterPassword(current, next, account);
      await api.changePassword({ currentAuthKey, newAuthKey, ...material });
      setCurrent("");
      setNext("");
      setConfirm("");
      setMsg({ ok: true, text: "Mot de passe maître changé. Tes autres appareils ont été déconnectés." });
    } catch (err) {
      setMsg({ ok: false, text: errorMessage(err) });
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="field stack" onSubmit={submit}>
      <span className="field-label">Changer le mot de passe maître</span>
      <input type="password" placeholder="Mot de passe actuel" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
      <input type="password" placeholder="Nouveau mot de passe" autoComplete="new-password" required value={next} onChange={(e) => setNext(e.target.value)} />
      <input type="password" placeholder="Confirmation" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} />
      {msg && <p className={msg.ok ? "toast" : "error"}>{msg.text}</p>}
      <button disabled={busy}>{busy ? "Dérivation des clés…" : "Changer"}</button>
    </form>
  );
}
