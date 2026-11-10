import { NextRequest, NextResponse } from 'next/server';
import { db, schema, verifyPassword, ensureDefaultAdminUser } from '@aegisops/db';
import { sql } from 'drizzle-orm';
import { createSessionToken, AUTH_COOKIE_NAME } from '@/lib/auth-token';

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const { username, password, rememberMe } = body;

    if (!username || !password) {
      return NextResponse.json(
        { error: 'Username and password are required' },
        { status: 400 }
      );
    }

    // Ensure database users table and default admin are initialized
    await ensureDefaultAdminUser();

    const normalizedInput = username.trim().toLowerCase();

    // Query user by username or email
    const users = await db
      .select()
      .from(schema.users)
      .where(
        sql`LOWER(${schema.users.username}) = ${normalizedInput} OR LOWER(${schema.users.email}) = ${normalizedInput}`
      )
      .limit(1);

    const user = users[0];

    if (!user) {
      return NextResponse.json(
        { error: 'Invalid username or password' },
        { status: 401 }
      );
    }

    if (!user.isActive) {
      return NextResponse.json(
        { error: 'Account is deactivated. Contact system administrator.' },
        { status: 403 }
      );
    }

    const isPasswordValid = verifyPassword(password, user.passwordHash);
    if (!isPasswordValid) {
      return NextResponse.json(
        { error: 'Invalid username or password' },
        { status: 401 }
      );
    }

    // Update last login timestamp
    await db
      .update(schema.users)
      .set({ lastLoginAt: new Date(), updatedAt: new Date() })
      .where(sql`${schema.users.id} = ${user.id}`);

    // Expiry: 30 days if rememberMe, otherwise 24 hours
    const expiresInSeconds = rememberMe ? 30 * 24 * 60 * 60 : 24 * 60 * 60;

    const token = await createSessionToken(
      {
        userId: user.id,
        username: user.username,
        name: user.name,
        email: user.email,
        role: user.role,
        mustChangePassword: user.mustChangePassword,
      },
      expiresInSeconds
    );

    const isProduction = process.env.NODE_ENV === 'production';

    const response = NextResponse.json({
      success: true,
      mustChangePassword: user.mustChangePassword,
      user: {
        id: user.id,
        username: user.username,
        name: user.name,
        email: user.email,
        role: user.role,
      },
    });

    response.cookies.set(AUTH_COOKIE_NAME, token, {
      httpOnly: true,
      secure: isProduction,
      sameSite: 'lax',
      path: '/',
      maxAge: expiresInSeconds,
    });

    return response;
  } catch (err: any) {
    console.error('[Auth API] Login error:', err);
    return NextResponse.json(
      { error: err?.message || 'Authentication failed' },
      { status: 500 }
    );
  }
}

