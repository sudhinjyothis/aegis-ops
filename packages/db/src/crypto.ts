import * as crypto from 'crypto';

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12; // 96-bit IV standard for AES-GCM

/**
 * Derives a consistent 32-byte key using SHA-256 over process.env.ENCRYPTION_KEY
 */
function getDerivedKey(customKey?: string): Buffer {
  const secret = customKey || process.env.ENCRYPTION_KEY || 'aegisops-super-secret-encryption-key-32b';
  return crypto.createHash('sha256').update(secret).digest();
}

/**
 * Encrypts an object or string into AES-256-GCM format: iv:authTag:ciphertext (in hex)
 */
export function encryptAuthPayload(payload: unknown, customKey?: string): string {
  if (payload === null || payload === undefined) return '';
  const plaintext = typeof payload === 'string' ? payload : JSON.stringify(payload);
  const iv = crypto.randomBytes(IV_LENGTH);
  const key = getDerivedKey(customKey);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);

  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
}

/**
 * Decrypts an AES-256-GCM string (iv:authTag:ciphertext) back to string or parsed object
 */
export function decryptAuthPayload<T = any>(encryptedStr: string, customKey?: string, parseJson = true): T {
  if (!encryptedStr || typeof encryptedStr !== 'string') {
    throw new Error('Invalid encrypted payload: non-empty string required');
  }

  const parts = encryptedStr.split(':');
  if (parts.length !== 3) {
    throw new Error('Invalid encrypted payload format: expected iv:authTag:ciphertext');
  }

  const [ivHex, authTagHex, cipherHex] = parts;
  const iv = Buffer.from(ivHex, 'hex');
  const authTag = Buffer.from(authTagHex, 'hex');
  const ciphertext = Buffer.from(cipherHex, 'hex');

  const key = getDerivedKey(customKey);
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(authTag);

  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  const plaintext = decrypted.toString('utf8');

  if (parseJson) {
    try {
      return JSON.parse(plaintext) as T;
    } catch {
      return plaintext as unknown as T;
    }
  }
  return plaintext as unknown as T;
}

/**
 * Redacts secrets, auth headers, and sensitive file paths from command lines or log strings
 */
export function redactSecretString(input: string): string {
  if (!input) return '';
  return input
    .replace(/(-sf|-secret-file)\s+([^\s]+)/gi, '$1 [REDACTED_SECRET_FILE]')
    .replace(/(-H|-headers)\s+([^\s]+)/gi, '$1 [REDACTED_AUTH_HEADER]')
    .replace(/(authorization:\s*bearer\s+)[^\s"']+/gi, '$1[REDACTED]')
    .replace(/(authorization:\s*basic\s+)[^\s"']+/gi, '$1[REDACTED]')
    .replace(/(cookie:\s*)[^\r\n"']+/gi, '$1[REDACTED_COOKIES]')
    .replace(/(token["']?\s*[:=]\s*["'])[^\s"']+(["'])/gi, '$1[REDACTED]$2')
    .replace(/(password["']?\s*[:=]\s*["'])[^\s"']+(["'])/gi, '$1[REDACTED]$2');
}
