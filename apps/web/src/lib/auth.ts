import { cookies } from 'next/headers';
import { AUTH_COOKIE_NAME, verifySessionToken, SessionPayload } from './auth-token';

export async function getCurrentUser(): Promise<SessionPayload | null> {
  try {
    const cookieStore = cookies();
    const token = cookieStore.get(AUTH_COOKIE_NAME)?.value;
    if (!token) return null;
    return await verifySessionToken(token);
  } catch {
    return null;
  }
}

export { AUTH_COOKIE_NAME };

