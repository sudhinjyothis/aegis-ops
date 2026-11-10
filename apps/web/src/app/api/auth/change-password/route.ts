import { NextRequest, NextResponse } from 'next/server';
import { db, schema, hashPassword, verifyPassword } from '@aegisops/db';
import { sql } from 'drizzle-orm';
import { getCurrentUser } from '@/lib/auth';
import { createSessionToken, AUTH_COOKIE_NAME } from '@/lib/auth-token';

export async function POST(req: NextRequest) {
  try {
    const session = await getCurrentUser();
    if (!session) {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
    }

    const body = await req.json();
    const { currentPassword, newPassword, confirmPassword } = body;

    if (!currentPassword || !newPassword || !confirmPassword) {
      return NextResponse.json(
        { error: 'All password fields are required' },
        { status: 400 }
      );
    }

    if (newPassword !== confirmPassword) {
      return NextResponse.json(
        { error: 'New password and confirmation do not match' },
        { status: 400 }
      );
    }

    if (newPassword.length < 8) {
      return NextResponse.json(
        { error: 'New password must be at least 8 characters long' },
        { status: 400 }
      );
    }

    if (newPassword === currentPassword) {
      return NextResponse.json(
        { error: 'New password cannot be the same as your current password' },
        { status: 400 }
      );
    }

    // Retrieve user from database
    const users = await db
      .select()
      .from(schema.users)
      .where(sql`${schema.users.id} = ${session.userId}`)
      .limit(1);

    const user = users[0];
    if (!user) {
      return NextResponse.json({ error: 'User not found' }, { status: 404 });
    }

    // Verify current password
    const isCurrentValid = verifyPassword(currentPassword, user.passwordHash);
    if (!isCurrentValid) {
      return NextResponse.json(
        { error: 'Current password is incorrect' },
        { status: 400 }
      );
    }

    // Hash new password and clear mustChangePassword flag
    const newHash = hashPassword(newPassword);

    await db
      .update(schema.users)
      .set({
        passwordHash: newHash,
        mustChangePassword: false,
        updatedAt: new Date(),
      })
      .where(sql`${schema.users.id} = ${user.id}`);

    // Create updated session token reflecting mustChangePassword = false
    const expiresInSeconds = 30 * 24 * 60 * 60;
    const updatedToken = await createSessionToken(
      {
        userId: user.id,
        username: user.username,
        name: user.name,
        email: user.email,
        role: user.role,
        mustChangePassword: false,
      },
      expiresInSeconds
    );

    const isProduction = process.env.NODE_ENV === 'production';
    const response = NextResponse.json({
      success: true,
      message: 'Password successfully changed. You now have full access.',
    });

    response.cookies.set(AUTH_COOKIE_NAME, updatedToken, {
      httpOnly: true,
      secure: isProduction,
      sameSite: 'lax',
      path: '/',
      maxAge: expiresInSeconds,
    });

    return response;
  } catch (err: any) {
    console.error('[Auth API] Change password error:', err);
    return NextResponse.json(
      { error: err?.message || 'Failed to change password' },
      { status: 500 }
    );
  }
}

