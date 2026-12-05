import type { MetadataRoute } from "next";

/**
 * Manifeste PWA : c'est lui qui rend l'app "installable" sur l'écran
 * d'accueil du téléphone, en plein écran, avec sa propre icône.
 */
export default function manifest(): MetadataRoute.Manifest {
  return {
    name: "Vault — mots de passe",
    short_name: "Vault",
    description: "Gestionnaire de mots de passe personnel, chiffré de bout en bout",
    start_url: "/",
    scope: "/",
    display: "standalone",
    orientation: "portrait",
    background_color: "#0b0d12",
    theme_color: "#0b0d12",
    lang: "fr",
    icons: [
      { src: "/icons/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" },
      { src: "/icons/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" },
      { src: "/icons/icon-maskable-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
    ],
  };
}
