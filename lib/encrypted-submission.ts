import { Aes256Gcm, CipherSuite, HkdfSha256 } from '@hpke/core';
import { MlKem768 } from '@hpke/ml-kem';
import type { VaultHpkeEncryptionKey } from '@onkernel/sdk/resources/vaults';
import type { CredentialSubmission } from '@onkernel/vault-react/data';
import { base64urlnopad } from '@scure/base';

export const suite = new CipherSuite({
  kem: new MlKem768(),
  kdf: new HkdfSha256(),
  aead: new Aes256Gcm(),
});

export function hpkeInfo(kid: string) {
  return new TextEncoder().encode(`kernel.vault.credential.hpke-v1.${kid}`);
}

/** Clears stay plaintext `null`; every entered value is ciphertext only Kernel can open. */
export type EncryptedFieldEdit = { encrypted_value: string } | { value: null };

export type EncryptedSubmission = {
  version: number;
  fields: Record<string, EncryptedFieldEdit>;
};

export async function encryptSubmission(
  submission: CredentialSubmission,
  key: VaultHpkeEncryptionKey,
): Promise<EncryptedSubmission> {
  const recipientPublicKey = await suite.kem.importKey('jwk', key.jwk, true);
  const info = hpkeInfo(key.kid);
  const fields: Record<string, EncryptedFieldEdit> = {};
  for (const [name, { value }] of Object.entries(submission.fields)) {
    if (value === null) {
      fields[name] = { value: null };
      continue;
    }
    // Each seal creates a fresh sender context for one field.
    const { enc, ct } = await suite.seal({ recipientPublicKey, info }, new TextEncoder().encode(value));
    const payload = new Uint8Array(enc.byteLength + ct.byteLength);
    payload.set(new Uint8Array(enc));
    payload.set(new Uint8Array(ct), enc.byteLength);
    fields[name] = { encrypted_value: `hpke-v1.${key.kid}.${base64urlnopad.encode(payload)}` };
  }
  return { version: submission.version, fields };
}
