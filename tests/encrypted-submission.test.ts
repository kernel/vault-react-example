import { expect, test } from 'bun:test';
import { createCollectionHandler } from '../lib/collection-handler';
import { encryptSubmission } from '../lib/encrypted-submission';
import type { CollectionRequest, CollectionRequestStore } from '../lib/request-store';
import { collectionTokenDigest } from '../lib/server-token';
import { KernelCredentialVaultClient, MockCredentialVaultClient, VaultInvalidRequestError } from '../lib/vault-client';

const origin = 'https://app.example.com';
const token = 'b'.repeat(43);
const request: CollectionRequest = {
  id: 'request-1',
  tokenDigest: collectionTokenDigest(token),
  vaultId: 'mock-vault',
  itemKey: 'mock-credential',
  itemId: 'mock-item',
  expiresAt: Date.now() + 60_000,
  consumedAt: null,
  revokedAt: null,
};

test('the backend explicitly requests the HPKE key', async () => {
  const key = await new MockCredentialVaultClient().encryptionKey(request);
  let path: string | undefined;
  let response = Response.json(key);
  const server = Bun.serve({
    hostname: '127.0.0.1',
    port: 0,
    fetch(req) {
      const url = new URL(req.url);
      path = url.pathname + url.search;
      return response;
    },
  });
  try {
    const client = new KernelCredentialVaultClient('test-key', server.url.origin);
    expect(await client.encryptionKey(request)).toEqual(key);
    expect(path).toBe('/vaults/mock-vault/encryption_key?alg=HPKE-ML-KEM-768');

    response = Response.json({ alg: 'ECDH-ES' });
    await expect(client.encryptionKey(request)).rejects.toThrow('unexpected vault encryption algorithm');
  } finally {
    server.stop();
  }
});

test('the browser encrypts every entered value and keeps clears as null', async () => {
  const vault = new MockCredentialVaultClient();
  const key = await vault.encryptionKey(request);
  const encrypted = await encryptSubmission(
    { version: 1, fields: { email: { value: 'user@example.com' }, password: { value: 'hunter2' } } },
    key,
  );
  expect(JSON.stringify(encrypted)).not.toContain('hunter2');
  expect(JSON.stringify(encrypted)).not.toContain('user@example.com');
  expect(Object.keys(encrypted.fields.password)).toEqual(['encrypted_value']);

  const cleared = await encryptSubmission({ version: 1, fields: { password: { value: null } } }, key);
  expect(cleared.fields.password).toEqual({ value: null });
});

test('repeated values use fresh HPKE encapsulations', async () => {
  const key = await new MockCredentialVaultClient().encryptionKey(request);
  const { fields } = await encryptSubmission(
    { version: 1, fields: { email: { value: 'same' }, password: { value: 'same' } } },
    key,
  );
  expect(fields.email).not.toEqual(fields.password);
});

test('ciphertext round-trips through the backend to the vault', async () => {
  const vault = new MockCredentialVaultClient();
  const stored = { ...request };
  const store: CollectionRequestStore = {
    findByTokenDigest: async (digest) => (digest === stored.tokenDigest ? stored : null),
    save: async () => {},
    markConsumed: async (_digest, consumedAt) => {
      stored.consumedAt = consumedAt;
    },
  };
  const handler = createCollectionHandler({ appOrigin: origin, store, vault, encrypted: true });
  const authorization = `Bearer ${token}`;

  const read = await handler(
    new Request(`${origin}/api/credential-requests/current`, { headers: { Authorization: authorization } }),
  );
  const { item, encryption_key } = await read.json();
  const body = JSON.stringify(
    await encryptSubmission(
      { version: item.version, fields: { email: { value: 'user@example.com' }, password: { value: 'hunter2' } } },
      encryption_key,
    ),
  );
  expect(body).not.toContain('hunter2');

  const write = await handler(
    new Request(`${origin}/api/credential-requests/current`, {
      method: 'PATCH',
      headers: { Authorization: authorization, Origin: origin, 'Content-Type': 'application/json' },
      body,
    }),
  );
  expect(write.status).toBe(200);
  const updated = await write.json();
  expect(updated.state.status).toBe('ready');
  expect(updated.state.fields.email).toEqual({ has_value: true, value: 'user@example.com' });
  expect(updated.state.fields.password).toEqual({ has_value: true });
  expect(stored.consumedAt).not.toBeNull();
});

test('the vault rejects tampered ciphertext and ciphertext for another vault', async () => {
  const vault = new MockCredentialVaultClient();
  const key = await vault.encryptionKey(request);
  const submission = await encryptSubmission(
    { version: 1, fields: { password: { value: 'hunter2' } } },
    key,
  );
  await expect(vault.update({ ...request, vaultId: 'other' }, submission)).rejects.toBeInstanceOf(
    VaultInvalidRequestError,
  );

  const edit = submission.fields.password;
  if (!('encrypted_value' in edit)) throw new Error('expected ciphertext');
  const [version, kid, encoded] = edit.encrypted_value.split('.');
  const payload = Buffer.from(encoded, 'base64url');
  payload[payload.length - 1] ^= 1;
  edit.encrypted_value = `${version}.${kid}.${payload.toString('base64url')}`;
  await expect(vault.update(request, submission)).rejects.toBeInstanceOf(VaultInvalidRequestError);
});
