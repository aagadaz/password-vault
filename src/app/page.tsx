import { connection } from "next/server";

export default async function Home() {
  await connection(); // rendu dynamique : nécessaire pour le nonce CSP
  return (
    <main style={{ fontFamily: "system-ui", padding: 32 }}>
      <h1>Vault</h1>
      <p>API prête. L'interface arrive à l'étape suivante.</p>
    </main>
  );
}
