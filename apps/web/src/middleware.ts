import { NextRequest, NextResponse } from 'next/server';
import { AUTH_COOKIE_NAME, verifySessionToken } from './lib/auth-token';

export async function middleware(req: NextRequest) {
  const { pathname } = req.nextUrl;

  // 1. Allow static assets and internal Next.js requests
  if (
    pathname.startsWith('/_next') ||
    pathname.startsWith('/static') ||
    pathname === '/favicon.ico' ||
    pathname.endsWith('.png') ||
    pathname.endsWith('.svg') ||
    pathname.endsWith('.jpg') ||
    pathname.endsWith('.jpeg') ||
    pathname.endsWith('.ico') ||
    pathname.endsWith('.woff') ||
    pathname.endsWith('.woff2')
  ) {
    return NextResponse.next();
  }

  // 2. Allow public auth login endpoint and webhooks
  if (
    pathname === '/login' ||
    pathname === '/api/auth/login' ||
    pathname === '/api/auth/logout' ||
    pathname.startsWith('/api/webhooks')
  ) {
    // If user is already authenticated and visits /login, redirect
    if (pathname === '/login') {
      const token = req.cookies.get(AUTH_COOKIE_NAME)?.value;
      const session = await verifySessionToken(token);
      if (session) {
        if (session.mustChangePassword) {
          return NextResponse.redirect(new URL('/change-password', req.url));
        }
        return NextResponse.redirect(new URL('/', req.url));
      }
    }
    return NextResponse.next();
  }

  // 3. Verify session token
  const token = req.cookies.get(AUTH_COOKIE_NAME)?.value;
  const session = await verifySessionToken(token);

  if (!session) {
    // Unauthenticated request
    if (pathname.startsWith('/api/')) {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
    }
    const loginUrl = new URL('/login', req.url);
    if (pathname !== '/') {
      loginUrl.searchParams.set('from', pathname);
    }
    return NextResponse.redirect(loginUrl);
  }

  // 4. Force password change check
  if (session.mustChangePassword) {
    // When mustChangePassword is true, allow ONLY change-password and auth APIs
    if (
      pathname === '/change-password' ||
      pathname.startsWith('/api/auth/')
    ) {
      return NextResponse.next();
    }

    if (pathname.startsWith('/api/')) {
      return NextResponse.json(
        {
          error: 'Password change required before accessing system resources',
          code: 'PASSWORD_CHANGE_REQUIRED',
        },
        { status: 403 }
      );
    }

    return NextResponse.redirect(new URL('/change-password', req.url));
  }

  // 5. If user has already changed password and attempts to visit /change-password, redirect to dashboard
  if (pathname === '/change-password' && !session.mustChangePassword) {
    return NextResponse.redirect(new URL('/', req.url));
  }

  const response = NextResponse.next();
  // Prevent browser caching for authenticated routes so bfcache doesn't restore protected content on Back button
  response.headers.set(
    'Cache-Control',
    'no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0'
  );
  response.headers.set('Pragma', 'no-cache');
  response.headers.set('Expires', '0');

  return response;
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};

