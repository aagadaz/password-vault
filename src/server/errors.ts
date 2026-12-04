/** Erreur métier avec un statut HTTP et un code stable que le client peut tester. */
export class HttpError extends Error {
  constructor(
    public status: number,
    public code: string,
    message?: string,
  ) {
    super(message ?? code);
  }
}
