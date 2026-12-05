import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "Vault",
  description: "Gestionnaire de mots de passe personnel, chiffré de bout en bout",
  robots: { index: false, follow: false },
  appleWebApp: { capable: true, title: "Vault", statusBarStyle: "black-translucent" },
  formatDetection: { telephone: false, email: false },
};

export const viewport: Viewport = {
  themeColor: "#0b0d12",
  width: "device-width",
  initialScale: 1,
  viewportFit: "cover", // utilise tout l'écran (encoche), géré par env(safe-area-inset-*)
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="fr">
      <body>{children}</body>
    </html>
  );
}
