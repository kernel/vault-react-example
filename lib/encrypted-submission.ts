import type { VaultRsaEncryptionKey } from '@onkernel/sdk/resources/vaults';
import { CompactEncrypt, importJWK } from 'jose';
import type { CredentialSubmission } from '@onkernel/vault-react/data';

/** Clears stay plaintext `null`; every entered value is ciphertext only Kernel can open. */
export type EncryptedFieldEdit = { encrypted_value: string } | { value: null };

export type EncryptedSubmission = {
  version: number;
  fields: Record<string, EncryptedFieldEdit>;
};

export async function encryptSubmission(
  submission: CredentialSubmission,
  key: VaultRsaEncryptionKey,
): Promise<EncryptedSubmission> {
  const publicKey = await importJWK(key.jwk, key.alg);
  const fields: Record<string, EncryptedFieldEdit> = {};
  for (const [name, { value }] of Object.entries(submission.fields)) {
    fields[name] = value === null
      ? { value: null }
      : {
          encrypted_value: await new CompactEncrypt(new TextEncoder().encode(value))
            .setProtectedHeader({ alg: key.alg, enc: key.enc, kid: key.kid })
            .encrypt(publicKey),
        };
  }
  return { version: submission.version, fields };
}
