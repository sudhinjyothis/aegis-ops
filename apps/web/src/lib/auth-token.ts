export interface SessionPayload {
  userId: string;
  username: string;
  role: string;
  name?: string | null;
  email?: string | null;
  mustChangePassword: boolean;
  exp: number; // unix timestamp in seconds
}

export const AUTH_COOKIE_NAME = 'aegisops_session';

const AUTH_SECRET =
  process.env.AUTH_SECRET ||
  'aegisops-airgap-auth-secret-key-2026-production-obsidian-telemetry';

function base64UrlEncodeBytes(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes)
      .toString('base64')
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function base64UrlDecodeToBytes(str: string): Uint8Array {
  let base64 = str.replace(/-/g, '+').replace(/_/g, '/');
  while (base64.length % 4) {
    base64 += '=';
  }
  const binary =
    typeof Buffer !== 'undefined'
      ? Buffer.from(base64, 'base64').toString('binary')
      : atob(base64);

  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function stringToBase64Url(str: string): string {
  const enc = new TextEncoder();
  return base64UrlEncodeBytes(enc.encode(str));
}

function base64UrlToString(str: string): string {
  const bytes = base64UrlDecodeToBytes(str);
  const dec = new TextDecoder();
  return dec.decode(bytes);
}

async function getHmacKey(): Promise<CryptoKey> {
  const enc = new TextEncoder();
  return await crypto.subtle.importKey(
    'raw',
    enc.encode(AUTH_SECRET),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

/**
 * Creates a cryptographically signed session token using Web Crypto HMAC-SHA256.
 * Zero external dependencies; works seamlessly in Node.js and Next.js Edge Runtime.
 */
export async function createSessionToken(
  payload: Omit<SessionPayload, 'exp'>,
  expiresInSeconds = 86400
): Promise<string> {
  const exp = Math.floor(Date.now() / 1000) + expiresInSeconds;
  const fullPayload: SessionPayload = { ...payload, exp };
  const data = stringToBase64Url(JSON.stringify(fullPayload));

  const key = await getHmacKey();
  const enc = new TextEncoder();
  const signatureBuffer = await crypto.subtle.sign('HMAC', key, enc.encode(data));
  const signature = base64UrlEncodeBytes(new Uint8Array(signatureBuffer));

  return `${data}.${signature}`;
}

/**
 * Verifies the cryptographic HMAC signature and expiry of a session token.
 * Returns the decoded payload or null if invalid/expired.
 */
export async function verifySessionToken(
  token?: string | null
): Promise<SessionPayload | null> {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;

  const [data, signature] = parts;
  try {
    const key = await getHmacKey();
    const enc = new TextEncoder();

    const sigBytes = base64UrlDecodeToBytes(signature);
    const isValid = await crypto.subtle.verify(
      'HMAC',
      key,
      sigBytes as unknown as BufferSource,
      enc.encode(data)
    );

    if (!isValid) return null;

    const jsonStr = base64UrlToString(data);
    const payload = JSON.parse(jsonStr) as SessionPayload;

    const now = Math.floor(Date.now() / 1000);
    if (payload.exp && payload.exp < now) {
      return null;
    }

    return payload;
  } catch (err) {
    return null;
  }
}
