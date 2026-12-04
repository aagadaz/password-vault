/**
 * Générateur de mots de passe sans biais.
 * `byte % n` favoriserait les premiers caractères quand 256 n'est pas multiple
 * de n. On utilise l'échantillonnage par rejet pour une distribution uniforme.
 */
export interface GeneratorOptions {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
}

const SETS = {
  lowercase: "abcdefghijkmnopqrstuvwxyz", // sans "l" (confusion avec 1/I)
  uppercase: "ABCDEFGHJKLMNPQRSTUVWXYZ", // sans I, O
  digits: "23456789", // sans 0, 1
  symbols: "!@#$%^&*()-_=+[]{};:,.?",
} as const;

export const DEFAULT_GENERATOR: GeneratorOptions = {
  length: 20,
  lowercase: true,
  uppercase: true,
  digits: true,
  symbols: true,
};

function randomIndex(n: number): number {
  const limit = 256 - (256 % n); // plus grand multiple de n ≤ 256
  const buf = new Uint8Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0]! < limit) return buf[0]! % n;
  }
}

export function generatePassword(opts: GeneratorOptions = DEFAULT_GENERATOR): string {
  const sets = (Object.keys(SETS) as (keyof typeof SETS)[])
    .filter((k) => opts[k])
    .map((k) => SETS[k]);
  if (sets.length === 0) throw new Error("Choisis au moins un type de caractère");
  if (opts.length < sets.length || opts.length > 128) throw new Error("Longueur invalide");

  const alphabet = sets.join("");
  // Garantit au moins un caractère de chaque famille choisie...
  const chars = sets.map((s) => s[randomIndex(s.length)]!);
  while (chars.length < opts.length) chars.push(alphabet[randomIndex(alphabet.length)]!);
  // ...puis mélange de Fisher-Yates pour que leur position soit imprévisible.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j]!, chars[i]!];
  }
  return chars.join("");
}

/** Entropie en bits : log2(taille de l'alphabet) × longueur. */
export function entropyBits(opts: GeneratorOptions): number {
  const size = (Object.keys(SETS) as (keyof typeof SETS)[])
    .filter((k) => opts[k])
    .reduce((n, k) => n + SETS[k].length, 0);
  return Math.floor(Math.log2(size) * opts.length);
}
