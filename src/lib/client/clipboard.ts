/**
 * Copie un secret et l'efface du presse-papier après un délai.
 * Le presse-papier est partagé avec TOUTES les apps (et souvent synchronisé
 * entre appareils) : un mot de passe ne doit pas y traîner.
 */
let timer: ReturnType<typeof setTimeout> | undefined;
export const CLIPBOARD_CLEAR_MS = 30_000;

export async function copySecret(value: string): Promise<void> {
  await navigator.clipboard.writeText(value);
  clearTimeout(timer);
  timer = setTimeout(async () => {
    try {
      // N'efface que si le presse-papier contient encore NOTRE secret
      // (readText peut être refusé : dans ce cas on efface quand même).
      const current = await navigator.clipboard.readText().catch(() => value);
      if (current === value) await navigator.clipboard.writeText("");
    } catch {
      /* page en arrière-plan : le navigateur refuse, rien à faire */
    }
  }, CLIPBOARD_CLEAR_MS);
}
