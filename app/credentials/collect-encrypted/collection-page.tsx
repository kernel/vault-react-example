'use client';

import { useEffect, useState } from 'react';
import type { VaultRsaEncryptionKey } from '@onkernel/sdk/resources/vaults';
import {
  CredentialForm,
  CredentialFormError,
  safeCredentialItem,
  type CollectionErrorCode,
  type CredentialItem,
} from '@onkernel/vault-react';
import { readCollectionToken } from '@/lib/collection-token';
import { encryptSubmission } from '@/lib/encrypted-submission';

const endpoint = '/api/credential-requests/current-encrypted';
const errorCodes = new Set<CollectionErrorCode>([
  'stale',
  'expired',
  'consumed',
  'unavailable',
  'invalid',
]);

async function responseError(response: Response, fallback: CollectionErrorCode) {
  const body: unknown = await response.json().catch(() => null);
  const code = body && typeof body === 'object' ? (body as { code?: unknown }).code : undefined;
  return typeof code === 'string' && errorCodes.has(code as CollectionErrorCode)
    ? (code as CollectionErrorCode)
    : fallback;
}

export function CollectionPage() {
  const [token, setToken] = useState<string | null>();

  useEffect(() => {
    setToken(readCollectionToken(window.location.hash));
    const reload = () => window.location.reload();
    window.addEventListener('hashchange', reload);
    return () => window.removeEventListener('hashchange', reload);
  }, []);

  if (token === undefined) return null;
  if (!token) return <Message>collection link unavailable.</Message>;
  return <RequestForm token={token} />;
}

function RequestForm({ token }: { token: string }) {
  const [collection, setCollection] = useState<{ item: CredentialItem; key: VaultRsaEncryptionKey }>();
  const [failure, setFailure] = useState<CollectionErrorCode>();
  const authorization = `Bearer ${token}`;

  useEffect(() => {
    const controller = new AbortController();
    void fetch(endpoint, {
      credentials: 'omit',
      cache: 'no-store',
      headers: { Authorization: authorization },
      signal: controller.signal,
    })
      .then(async (response) => {
        if (!response.ok) throw new CredentialFormError(await responseError(response, 'unavailable'));
        const body = await response.json();
        const item = safeCredentialItem(body.item);
        const key = vaultEncryptionKey(body.encryption_key);
        if (!controller.signal.aborted) setCollection({ item, key });
      })
      .catch((error: unknown) => {
        if (!controller.signal.aborted) {
          setFailure(error instanceof CredentialFormError ? error.code : 'unavailable');
        }
      });
    return () => controller.abort();
  }, [authorization]);

  if (failure) {
    const messages: Partial<Record<CollectionErrorCode, string>> = {
      expired: 'this collection link expired. request a new link.',
      consumed: 'this collection was already completed.',
    };
    return <Message>{messages[failure] ?? 'collection unavailable. request a new link.'}</Message>;
  }
  if (!collection) return <p role="status">loading credential fields…</p>;

  return (
    <CredentialForm
      className="customer-credential-form"
      item={collection.item}
      submitLabel="Save credentials"
      onSubmit={async (submission) => {
        const response = await fetch(endpoint, {
          method: 'PATCH',
          credentials: 'omit',
          cache: 'no-store',
          headers: { Authorization: authorization, 'Content-Type': 'application/json' },
          body: JSON.stringify(await encryptSubmission(submission, collection.key)),
        });
        if (!response.ok) {
          throw new CredentialFormError(await responseError(response, 'unavailable'));
        }
        window.history.replaceState(null, '', window.location.pathname);
      }}
    />
  );
}

function vaultEncryptionKey(value: unknown): VaultRsaEncryptionKey {
  const key = value as VaultRsaEncryptionKey | undefined;
  if (
    typeof key?.kid !== 'string' ||
    key.alg !== 'RSA-OAEP-256' ||
    key.enc !== 'A256GCM' ||
    key.jwk?.kty !== 'RSA' ||
    typeof key.jwk.n !== 'string' ||
    typeof key.jwk.e !== 'string'
  ) {
    throw new CredentialFormError('unavailable');
  }
  return { kid: key.kid, alg: key.alg, enc: key.enc, jwk: { kty: 'RSA', n: key.jwk.n, e: key.jwk.e } };
}

function Message({ children }: { children: React.ReactNode }) {
  return <p role="alert">{children}</p>;
}
