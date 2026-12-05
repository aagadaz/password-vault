"use client";
import { useState } from "react";
import { DEFAULT_GENERATOR, entropyBits, generatePassword, type GeneratorOptions } from "@/lib/crypto/generator";

export function PasswordGenerator({ onUse }: { onUse: (password: string) => void }) {
  const [opts, setOpts] = useState<GeneratorOptions>(DEFAULT_GENERATOR);
  const [value, setValue] = useState(() => generatePassword(DEFAULT_GENERATOR));

  const update = (next: GeneratorOptions) => {
    setOpts(next);
    try {
      setValue(generatePassword(next));
    } catch {
      /* combinaison invalide (aucune famille cochée) : on garde l'ancienne valeur */
    }
  };
  const bits = entropyBits(opts);
  const strength = bits >= 100 ? "excellente" : bits >= 70 ? "bonne" : bits >= 50 ? "moyenne" : "faible";

  return (
    <div className="generator">
      <code className="generated">{value}</code>
      <label className="row">
        Longueur : {opts.length}
        <input type="range" min={8} max={64} value={opts.length} onChange={(e) => update({ ...opts, length: Number(e.target.value) })} />
      </label>
      <div className="row wrap">
        {(["lowercase", "uppercase", "digits", "symbols"] as const).map((k) => (
          <label key={k} className="check">
            <input type="checkbox" checked={opts[k]} onChange={(e) => update({ ...opts, [k]: e.target.checked })} />
            {{ lowercase: "a-z", uppercase: "A-Z", digits: "2-9", symbols: "!@#" }[k]}
          </label>
        ))}
      </div>
      <p className="muted">
        Entropie : {bits} bits ({strength})
      </p>
      <div className="row">
        <button type="button" onClick={() => update(opts)}>Régénérer</button>
        <button type="button" className="primary" onClick={() => onUse(value)}>Utiliser</button>
      </div>
    </div>
  );
}
