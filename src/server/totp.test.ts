import { describe, expect, it } from "vitest";
import { base32Decode, base32Encode, generateRecoveryCodes, hotp, otpauthUri, timeStep, verifyTotp } from "./auth/totp";

const RFC_SECRET = base32Encode(Buffer.from("12345678901234567890"));

describe("TOTP / HOTP", () => {
  it("vecteurs officiels RFC 4226 (HOTP)", () => {
    expect(hotp(RFC_SECRET, 0)).toBe("755224");
    expect(hotp(RFC_SECRET, 1)).toBe("287082");
    expect(hotp(RFC_SECRET, 9)).toBe("520489");
  });

  it("vecteurs officiels RFC 6238 (TOTP SHA-1, 8 chiffres)", () => {
    expect(hotp(RFC_SECRET, timeStep(59_000), 8)).toBe("94287082");
    expect(hotp(RFC_SECRET, timeStep(1111111109_000), 8)).toBe("07081804");
    expect(hotp(RFC_SECRET, timeStep(1234567890_000), 8)).toBe("89005924");
  });

  it("base32 aller-retour", () => {
    const b = Buffer.from([0, 1, 2, 250, 255, 128, 7]);
    expect(base32Decode(base32Encode(b))).toEqual(b);
  });

  it("tolère ±30 s mais pas plus, et refuse le rejeu", () => {
    const now = 1_700_000_000_000;
    const code = hotp(RFC_SECRET, timeStep(now));
    expect(verifyTotp(RFC_SECRET, code, null, now + 30_000)).toBe(timeStep(now));
    expect(verifyTotp(RFC_SECRET, code, null, now + 90_000)).toBeNull();
    expect(verifyTotp(RFC_SECRET, code, timeStep(now), now)).toBeNull(); // déjà utilisé
  });

  it("codes de secours au bon format et uniques", () => {
    const codes = generateRecoveryCodes();
    expect(codes).toHaveLength(8);
    expect(new Set(codes).size).toBe(8);
    codes.forEach((c) => expect(c).toMatch(/^[A-Z2-7]{4}-[A-Z2-7]{4}$/));
  });

  it("URI otpauth compatible Google Authenticator / Aegis / 1Password", () => {
    expect(otpauthUri("ABC", "moi@x.fr")).toBe(
      "otpauth://totp/Vault%3Amoi%40x.fr?secret=ABC&issuer=Vault&algorithm=SHA1&digits=6&period=30",
    );
  });
});
