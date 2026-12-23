import crypto from 'crypto';
import type { Request, Response, NextFunction } from 'express';
import { eq, and, gt } from 'drizzle-orm';
import { db } from '../db/index.ts';
import { authSessions, profiles, type UserRole } from '../db/schema.ts';
import { adminAuth } from '../lib/firebase-admin.ts';

const OWNER_ADMIN_EMAIL = (process.env['ADMIN_EMAIL'] || 'maindhankumar543@gmail.com').trim().toLowerCase();

export interface PublicProfile {
  id: string;
  fullName: string;
  email: string;
  role: UserRole;
  department: string;
  avatarUrl: string | null;
  isActive: boolean;
  authProvider: 'google' | 'password';
  createdAt: Date;
}

export interface AuthRequest extends Request {
  profile?: PublicProfile;
  rawToken?: string;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string | null): boolean {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, keyHex] = storedHash.split(':');
  if (!salt || !keyHex) return false;
  try {
    const keyBuf = Buffer.from(keyHex, 'hex');
    const derivedBuf = crypto.scryptSync(password, salt, keyBuf.length);
    return keyBuf.length === derivedBuf.length && crypto.timingSafeEqual(keyBuf, derivedBuf);
  } catch {
    return false;
  }
}

export function hashToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export async function createDbSession(userId: string): Promise<{ token: string; expiresAt: Date }> {
  const token = crypto.randomBytes(32).toString('base64url');
  const tokenHash = hashToken(token);
  const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000); // 7 days

  await db.insert(authSessions).values({
    userId,
    tokenHash,
    expiresAt,
  });

  return { token, expiresAt };
}

export function isInitialAdminEmail(email: string): boolean {
  return email.trim().toLowerCase() === OWNER_ADMIN_EMAIL;
}

export function toPublicProfile(
  row: typeof profiles.$inferSelect,
  provider: 'google' | 'password'
): PublicProfile {
  return {
    id: row.id,
    fullName: row.fullName,
    email: row.email,
    role: row.role,
    department: row.department,
    avatarUrl: row.avatarUrl,
    isActive: row.isActive,
    authProvider: provider,
    createdAt: row.createdAt,
  };
}

export async function upsertFirebaseUser(params: {
  uid: string;
  email: string;
  name?: string;
  picture?: string;
}): Promise<typeof profiles.$inferSelect> {
  const normalizedEmail = params.email.trim().toLowerCase();
  const shouldBeAdmin = isInitialAdminEmail(normalizedEmail);

  // Check if profile already exists by firebaseUid or email
  const existingByUid = await db
    .select()
    .from(profiles)
    .where(eq(profiles.firebaseUid, params.uid))
    .limit(1);

  if (existingByUid.length > 0) {
    const current = existingByUid[0];
    const [updated] = await db
      .update(profiles)
      .set({
        email: normalizedEmail,
        avatarUrl: current.avatarUrl || params.picture || null,
        role: shouldBeAdmin && current.role !== 'admin' ? 'admin' : current.role,
        updatedAt: new Date(),
      })
      .where(eq(profiles.id, current.id))
      .returning();
    return updated;
  }

  const existingByEmail = await db
    .select()
    .from(profiles)
    .where(eq(profiles.email, normalizedEmail))
    .limit(1);

  if (existingByEmail.length > 0) {
    const current = existingByEmail[0];
    const [updated] = await db
      .update(profiles)
      .set({
        firebaseUid: params.uid,
        avatarUrl: current.avatarUrl || params.picture || null,
        isDirectoryOnly: false,
        role: shouldBeAdmin ? 'admin' : current.role,
        updatedAt: new Date(),
      })
      .where(eq(profiles.id, current.id))
      .returning();
    return updated;
  }

  const defaultName = params.name?.trim() || normalizedEmail.split('@')[0] || 'User';
  const [created] = await db
    .insert(profiles)
    .values({
      firebaseUid: params.uid,
      email: normalizedEmail,
      fullName: defaultName,
      role: shouldBeAdmin ? 'admin' : 'employee',
      department: shouldBeAdmin ? 'Information Security' : 'Operations',
      avatarUrl:
        params.picture ||
        (shouldBeAdmin ? '/src/assets/images/avatar_admin_user_1798003041345.jpg' : '/src/assets/images/avatar_employee_user_1798003041998.jpg'),
      isActive: true,
      isDirectoryOnly: false,
    })
    .returning();

  return created;
}

export const requireAuth = async (
  req: AuthRequest,
  res: Response,
  next: NextFunction
): Promise<void> => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }

  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    res.status(401).json({ error: 'Missing authentication token.' });
    return;
  }

  req.rawToken = token;

  // 1. Check PostgreSQL hashed session token first if it looks like our opaque session token (not a JWT with 2 dots)
  const isJwt = token.split('.').length === 3;

  try {
    if (!isJwt) {
      const tokenHash = hashToken(token);
      const rows = await db
        .select({
          profile: profiles,
        })
        .from(authSessions)
        .innerJoin(profiles, eq(authSessions.userId, profiles.id))
        .where(and(eq(authSessions.tokenHash, tokenHash), gt(authSessions.expiresAt, new Date())))
        .limit(1);

      if (rows.length === 0) {
        res.status(401).json({ error: 'Session expired or invalid. Please sign in again.' });
        return;
      }

      if (!rows[0].profile.isActive) {
        res.status(403).json({ error: 'Your account has been deactivated by an administrator.' });
        return;
      }

      req.profile = toPublicProfile(rows[0].profile, 'password');
      next();
      return;
    }

    // 2. Verify Firebase ID Token cryptographically via Firebase Admin SDK
    const decoded = await adminAuth.verifyIdToken(token);
    if (!decoded.email) {
      res.status(401).json({ error: 'Verified account email is required.' });
      return;
    }

    const row = await upsertFirebaseUser({
      uid: decoded.uid,
      email: decoded.email,
      name: decoded.name,
      picture: decoded.picture,
    });

    if (!row.isActive) {
      res.status(403).json({ error: 'Your account has been deactivated by an administrator.' });
      return;
    }

    req.profile = toPublicProfile(row, 'google');
    next();
  } catch (err) {
    console.error('Auth verification failed:', err instanceof Error ? err.message : 'unknown');
    res.status(401).json({ error: 'Invalid or expired authentication credentials.' });
  }
};

export const requireAdmin = (req: AuthRequest, res: Response, next: NextFunction): void => {
  if (!req.profile) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (req.profile.role !== 'admin') {
    res.status(403).json({ error: 'Administrator privileges required for this action.' });
    return;
  }
  next();
};
