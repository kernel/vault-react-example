import Kernel, { APIError, ConflictError } from '@onkernel/sdk';
import type { VaultHpkeEncryptionKey } from '@onkernel/sdk/resources/vaults';
import type { CredentialVaultItem, VaultItem } from '@onkernel/sdk/resources/vaults/items';
import type { CredentialItem, CredentialSubmission } from '@onkernel/vault-react/data';
import { base64urlnopad } from '@scure/base';
import { hpkeInfo, suite, type EncryptedSubmission } from './encrypted-submission';
import type { CollectionRequest } from './request-store';

export class VaultConflictError extends Error {}
export class VaultInvalidRequestError extends Error {}

export interface CredentialVaultClient {
  retrieve(request: CollectionRequest): Promise<unknown>;
  encryptionKey(request: CollectionRequest): Promise<VaultHpkeEncryptionKey>;
  update(request: CollectionRequest, submission: CredentialSubmission | EncryptedSubmission): Promise<unknown>;
}

function credentialItem(item: VaultItem): CredentialVaultItem {
  if (item.type !== 'credential') throw new Error('unexpected vault item type');
  return item;
}

export class KernelCredentialVaultClient implements CredentialVaultClient {
  private readonly kernel: Kernel;
  private readonly requestOptions = {
    fetchOptions: { cache: 'no-store', redirect: 'error' },
  } as const;

  constructor(apiKey: string, baseURL?: string) {
    this.kernel = new Kernel({ apiKey, maxRetries: 0, ...(baseURL ? { baseURL } : {}) });
  }

  async retrieve(request: CollectionRequest) {
    return credentialItem(
      await this.kernel.vaults.items.retrieve(
        request.itemKey,
        { id_or_name: request.vaultId },
        this.requestOptions,
      ),
    );
  }

  async encryptionKey(request: CollectionRequest): Promise<VaultHpkeEncryptionKey> {
    const key = await this.kernel.vaults.retrieveEncryptionKey(
      request.vaultId,
      { alg: 'HPKE-ML-KEM-768' },
      this.requestOptions,
    );
    if (key.alg !== 'HPKE-ML-KEM-768') throw new Error('unexpected vault encryption algorithm');
    return key;
  }

  async update(request: CollectionRequest, submission: CredentialSubmission | EncryptedSubmission) {
    try {
      return credentialItem(
        await this.kernel.vaults.items.update(
          request.itemKey,
          {
            id_or_name: request.vaultId,
            type: 'credential',
            expected_item_id: request.itemId,
            version: submission.version,
            spec: { fields: submission.fields },
          },
          this.requestOptions,
        ),
      );
    } catch (error) {
      if (error instanceof ConflictError) throw new VaultConflictError();
      if (error instanceof APIError && error.status === 400) throw new VaultInvalidRequestError();
      throw error;
    }
  }
}

/** Stands in for Kernel, including decrypting `encrypted_value` with the vault's private key. */
export class MockCredentialVaultClient implements CredentialVaultClient {
  private readonly items = new Map<string, CredentialItem>();
  private readonly keys = new Map<string, Promise<CryptoKeyPair & { kid: string }>>();

  async retrieve(request: CollectionRequest) {
    const item = this.items.get(request.itemId) ?? this.createItem(request.itemId);
    this.items.set(request.itemId, item);
    return structuredClone(item);
  }

  async encryptionKey(request: CollectionRequest): Promise<VaultHpkeEncryptionKey> {
    const { publicKey, kid } = await this.keyPair(request.vaultId);
    const pub = base64urlnopad.encode(new Uint8Array(await suite.kem.serializePublicKey(publicKey)));
    return {
      kid,
      alg: 'HPKE-ML-KEM-768',
      enc: 'A256GCM',
      jwk: { kty: 'AKP', alg: 'ML-KEM-768', pub },
    };
  }

  async update(request: CollectionRequest, submission: CredentialSubmission | EncryptedSubmission) {
    const item = await this.retrieve(request);
    if (item.version !== submission.version) throw new VaultConflictError();
    for (const [name, edit] of Object.entries(submission.fields)) {
      const field = item.spec.fields.find((candidate) => candidate.name === name);
      if (!field) throw new VaultInvalidRequestError();
      const value = 'encrypted_value' in edit
        ? await this.decrypt(request.vaultId, edit.encrypted_value)
        : edit.value;
      item.state.fields[name] = value === null || value === ''
        ? { has_value: false }
        : field.sensitive
          ? { has_value: true }
          : { has_value: true, value };
    }
    item.version += 1;
    item.state.status = 'ready';
    this.items.set(request.itemId, item);
    return structuredClone(item);
  }

  private async decrypt(vaultId: string, encrypted: string) {
    const [version, kid, encoded, extra] = encrypted.split('.');
    const key = await this.keyPair(vaultId);
    if (version !== 'hpke-v1' || kid !== key.kid || !encoded || extra !== undefined) {
      throw new VaultInvalidRequestError();
    }
    try {
      const payload = base64urlnopad.decode(encoded);
      const enc = payload.slice(0, suite.kem.encSize);
      const plaintext = await suite.open(
        { recipientKey: key.privateKey, enc, info: hpkeInfo(kid) },
        payload.slice(suite.kem.encSize),
      );
      return new TextDecoder('utf-8', { fatal: true }).decode(plaintext);
    } catch {
      throw new VaultInvalidRequestError();
    }
  }

  private keyPair(vaultId: string) {
    let pair = this.keys.get(vaultId);
    if (!pair) {
      pair = suite.kem.generateKeyPair().then(({ publicKey, privateKey }) => ({
        publicKey, privateKey, kid: `vtk_${crypto.randomUUID()}`,
      }));
      this.keys.set(vaultId, pair);
    }
    return pair;
  }

  private createItem(id: string): CredentialItem {
    return {
      id,
      type: 'credential',
      version: 1,
      spec: {
        description: 'Enter the credentials requested by the application.',
        fields: [
          { name: 'email', type: 'email', required: true, sensitive: false },
          { name: 'password', type: 'password', required: true, sensitive: true },
        ],
      },
      state: {
        status: 'pending_collection',
        fields: { email: { has_value: false }, password: { has_value: false } },
      },
    };
  }
}
