import { connection } from "next/server";
import { VaultApp } from "@/components/VaultApp";

export default async function Home() {
  await connection(); // rendu dynamique : nécessaire pour que chaque réponse ait son nonce CSP
  return <VaultApp />;
}
