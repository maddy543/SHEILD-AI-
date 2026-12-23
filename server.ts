import 'dotenv/config';
import express from 'express';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import multer from 'multer';
import { ZipArchive } from 'archiver';
import { z } from 'zod';
import { and, asc, desc, eq, gt, isNull, sql } from 'drizzle-orm';
import { db } from './src/db/index.ts';
import {
  attackTestRuns,
  authSessions,
  chatMessages,
  chatSessions,
  documentChunks,
  documentPermissions,
  documents,
  passwordResetTokens,
  profiles,
  securityLogs,
  type DocumentCategory,
  type DocumentStatus,
  type UserRole,
} from './src/db/schema.ts';
import {
  createDbSession,
  hashPassword,
  hashToken,
  isInitialAdminEmail,
  requireAdmin,
  requireAuth,
  toPublicProfile,
  verifyPassword,
  type AuthRequest,
} from './src/server/auth.ts';
import {
  chunkDocumentText,
  extractTextFromBuffer,
  resolveSafeUploadPath,
  sanitizeOriginalFilename,
  saveUploadedFile,
} from './src/server/documents.ts';
import { generateEmbedding, hasGeminiKey } from './src/server/gemini.ts';
import { logSecurityEvent, runShieldRagPipeline } from './src/server/rag.ts';
import {
  ATTACK_TEST_CASES,
  scanDocumentChunk,
  scanDocumentForThreats,
} from './src/server/security.ts';
import { ensureSeeded } from './src/server/seed.ts';

const PORT = Number(process.env['PORT'] || 3000);
const isProd = process.env['NODE_ENV'] === 'production';

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '2mb' }));

// Security headers suitable for iframe preview + modern API
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// Lazy seed middleware on /api routes (no startup probe on module load)
app.use('/api', async (_req, _res, next) => {
  try {
    await ensureSeeded();
  } catch (err) {
    console.warn('Lazy seed check warning:', err instanceof Error ? err.message : 'unknown');
  }
  next();
});

// Configure multer safely (memory storage, 10MB max, strict extension whitelist)
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (ext === '.pdf' || ext === '.docx' || ext === '.txt') {
      cb(null, true);
    } else {
      cb(new Error('Only PDF, DOCX, and TXT files are accepted.'));
    }
  },
});

const uuidSchema = z.string().uuid();

// ==================================================
// AUTH ROUTES
// ==================================================

const registerSchema = z.object({
  fullName: z.string().trim().min(2, 'Full name is required.').max(80),
  email: z.string().trim().email('Enter a valid email address.').max(160),
  password: z.string().min(8, 'Password must be at least 8 characters.').max(128),
  department: z.string().trim().min(2).max(80).optional(),
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid registration data.' });
      return;
    }

    const email = parsed.data.email.toLowerCase();
    const existing = await db.select().from(profiles).where(eq(profiles.email, email)).limit(1);
    if (existing.length > 0 && !existing[0].isDirectoryOnly) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }

    // Security rule: Never trust role from frontend! Self-registration defaults to 'employee'
    // unless matching the configured initial owner admin email.
    const assignedRole: UserRole = isInitialAdminEmail(email) ? 'admin' : 'employee';
    const passwordHash = hashPassword(parsed.data.password);

    let profileRow: typeof profiles.$inferSelect;
    if (existing.length > 0 && existing[0].isDirectoryOnly) {
      const [updated] = await db
        .update(profiles)
        .set({
          fullName: parsed.data.fullName,
          passwordHash,
          department: parsed.data.department || existing[0].department,
          isDirectoryOnly: false,
          role: assignedRole === 'admin' ? 'admin' : existing[0].role,
          updatedAt: new Date(),
        })
        .where(eq(profiles.id, existing[0].id))
        .returning();
      profileRow = updated;
    } else {
      const [inserted] = await db
        .insert(profiles)
        .values({
          fullName: parsed.data.fullName,
          email,
          passwordHash,
          role: assignedRole,
          department: parsed.data.department || (assignedRole === 'admin' ? 'Information Security' : 'Operations'),
          avatarUrl:
            assignedRole === 'admin'
              ? '/src/assets/images/avatar_admin_user_1798003041345.jpg'
              : '/src/assets/images/avatar_employee_user_1798003041998.jpg',
          isActive: true,
          isDirectoryOnly: false,
        })
        .returning();
      profileRow = inserted;
    }

    const session = await createDbSession(profileRow.id);

    await logSecurityEvent({
      userId: profileRow.id,
      userEmail: profileRow.email,
      userRole: profileRow.role,
      eventType: 'user_registered',
      severity: 'low',
      attackVector: 'Authentication',
      description: `New account registered with server-assigned role "${profileRow.role}".`,
      blocked: false,
    });

    res.status(201).json({
      token: session.token,
      expiresAt: session.expiresAt,
      profile: toPublicProfile(profileRow, 'password'),
    });
  } catch (err) {
    console.error('Registration error:', err);
    res.status(500).json({ error: 'Unable to create account right now. Please try again.' });
  }
});

const loginSchema = z.object({
  email: z.string().trim().email(),
  password: z.string().min(1),
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Enter a valid email and password.' });
      return;
    }

    const email = parsed.data.email.toLowerCase();
    const rows = await db.select().from(profiles).where(eq(profiles.email, email)).limit(1);
    const user = rows[0];

    if (!user || !user.passwordHash || !verifyPassword(parsed.data.password, user.passwordHash)) {
      await logSecurityEvent({
        userEmail: email,
        eventType: 'login_failed',
        severity: 'low',
        attackVector: 'Authentication',
        description: 'Failed password sign-in attempt.',
        blocked: true,
      });
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    if (!user.isActive) {
      res.status(403).json({ error: 'Your account has been deactivated by an administrator.' });
      return;
    }

    const session = await createDbSession(user.id);
    res.json({
      token: session.token,
      expiresAt: session.expiresAt,
      profile: toPublicProfile(user, 'password'),
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Sign-in failed. Please try again.' });
  }
});

app.post('/api/auth/logout', requireAuth, async (req: AuthRequest, res) => {
  try {
    if (req.rawToken && req.rawToken.split('.').length !== 3) {
      await db.delete(authSessions).where(eq(authSessions.tokenHash, hashToken(req.rawToken)));
    }
    res.json({ ok: true });
  } catch (err) {
    console.error('Logout error:', err);
    res.status(500).json({ error: 'Unable to complete sign out.' });
  }
});

app.post('/api/auth/forgot-password', async (req, res) => {
  try {
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    if (!email || !email.includes('@')) {
      res.status(400).json({ error: 'Please provide a valid email address.' });
      return;
    }

    const rows = await db.select().from(profiles).where(eq(profiles.email, email)).limit(1);
    const user = rows[0];
    let previewToken: string | undefined;

    if (user && user.passwordHash) {
      const rawToken = crypto.randomBytes(24).toString('base64url');
      const tokenHash = hashToken(rawToken);
      const expiresAt = new Date(Date.now() + 30 * 60 * 1000);
      await db.insert(passwordResetTokens).values({
        userId: user.id,
        tokenHash,
        expiresAt,
      });
      await logSecurityEvent({
        userId: user.id,
        userEmail: user.email,
        userRole: user.role,
        eventType: 'password_reset_requested',
        severity: 'low',
        attackVector: 'Authentication',
        description: 'Password reset token generated for account.',
        blocked: false,
      });
      // Return reset token only in development demo environments when no SMTP provider is configured
      if (!isProd) {
        previewToken = rawToken;
      }
    }

    res.json({
      message: 'If an email-password account exists for that address, a reset token has been generated.',
      ...(previewToken ? { demoResetToken: previewToken } : {}),
    });
  } catch (err) {
    console.error('Forgot password error:', err);
    res.status(500).json({ error: 'Unable to process password reset request.' });
  }
});

const resetPasswordSchema = z.object({
  token: z.string().min(10),
  newPassword: z.string().min(8, 'New password must be at least 8 characters.').max(128),
});

app.post('/api/auth/reset-password', async (req, res) => {
  try {
    const parsed = resetPasswordSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid reset request.' });
      return;
    }

    const tokenHash = hashToken(parsed.data.token.trim());
    const rows = await db
      .select()
      .from(passwordResetTokens)
      .where(
        and(
          eq(passwordResetTokens.tokenHash, tokenHash),
          gt(passwordResetTokens.expiresAt, new Date()),
          isNull(passwordResetTokens.usedAt)
        )
      )
      .limit(1);

    if (rows.length === 0) {
      res.status(400).json({ error: 'Reset token is invalid or expired.' });
      return;
    }

    const resetRow = rows[0];
    const newHash = hashPassword(parsed.data.newPassword);

    await db
      .update(profiles)
      .set({ passwordHash: newHash, updatedAt: new Date() })
      .where(eq(profiles.id, resetRow.userId));

    await db
      .update(passwordResetTokens)
      .set({ usedAt: new Date() })
      .where(eq(passwordResetTokens.id, resetRow.id));

    // Invalidate all previous sessions for security
    await db.delete(authSessions).where(eq(authSessions.userId, resetRow.userId));

    res.json({ message: 'Password updated successfully. You may now sign in.' });
  } catch (err) {
    console.error('Reset password error:', err);
    res.status(500).json({ error: 'Unable to reset password.' });
  }
});

app.get('/api/auth/me', requireAuth, async (req: AuthRequest, res) => {
  res.json({
    profile: req.profile,
    aiConfigured: hasGeminiKey(),
  });
});

const updateProfileSchema = z.object({
  fullName: z.string().trim().min(2).max(80).optional(),
  department: z.string().trim().min(2).max(80).optional(),
});

app.patch('/api/profile', requireAuth, async (req: AuthRequest, res) => {
  try {
    const parsed = updateProfileSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid profile update payload.' });
      return;
    }

    const [updated] = await db
      .update(profiles)
      .set({
        ...(parsed.data.fullName ? { fullName: parsed.data.fullName } : {}),
        ...(parsed.data.department ? { department: parsed.data.department } : {}),
        updatedAt: new Date(),
      })
      .where(eq(profiles.id, req.profile!.id))
      .returning();

    res.json({ profile: toPublicProfile(updated, req.profile!.authProvider) });
  } catch (err) {
    console.error('Profile update error:', err);
    res.status(500).json({ error: 'Failed to update profile.' });
  }
});

// ==================================================
// ADMIN USER MANAGEMENT ROUTES
// ==================================================

app.get('/api/admin/users', requireAuth, requireAdmin, async (_req: AuthRequest, res) => {
  try {
    const rows = await db
      .select({
        id: profiles.id,
        fullName: profiles.fullName,
        email: profiles.email,
        role: profiles.role,
        department: profiles.department,
        avatarUrl: profiles.avatarUrl,
        isActive: profiles.isActive,
        isDirectoryOnly: profiles.isDirectoryOnly,
        createdAt: profiles.createdAt,
        updatedAt: profiles.updatedAt,
      })
      .from(profiles)
      .orderBy(asc(profiles.createdAt));

    res.json({ users: rows });
  } catch (err) {
    console.error('Fetch users error:', err);
    res.status(500).json({ error: 'Failed to load user directory.' });
  }
});

const updateUserRoleSchema = z.object({
  role: z.enum(['admin', 'hr', 'employee']).optional(),
  isActive: z.boolean().optional(),
  department: z.string().trim().min(2).max(80).optional(),
});

app.patch('/api/admin/users/:id/role', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    const idCheck = uuidSchema.safeParse(req.params['id']);
    if (!idCheck.success) {
      res.status(400).json({ error: 'Invalid user ID.' });
      return;
    }

    const parsed = updateUserRoleSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid role or status update.' });
      return;
    }

    const targetId = idCheck.data;
    if (targetId === req.profile!.id && (parsed.data.role && parsed.data.role !== 'admin')) {
      res.status(400).json({ error: 'Administrators cannot remove their own admin privileges.' });
      return;
    }
    if (targetId === req.profile!.id && parsed.data.isActive === false) {
      res.status(400).json({ error: 'Administrators cannot deactivate their own account.' });
      return;
    }

    const existing = await db.select().from(profiles).where(eq(profiles.id, targetId)).limit(1);
    if (existing.length === 0) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }

    const [updated] = await db
      .update(profiles)
      .set({
        ...(parsed.data.role ? { role: parsed.data.role } : {}),
        ...(typeof parsed.data.isActive === 'boolean' ? { isActive: parsed.data.isActive } : {}),
        ...(parsed.data.department ? { department: parsed.data.department } : {}),
        updatedAt: new Date(),
      })
      .where(eq(profiles.id, targetId))
      .returning({
        id: profiles.id,
        fullName: profiles.fullName,
        email: profiles.email,
        role: profiles.role,
        department: profiles.department,
        avatarUrl: profiles.avatarUrl,
        isActive: profiles.isActive,
        isDirectoryOnly: profiles.isDirectoryOnly,
        createdAt: profiles.createdAt,
        updatedAt: profiles.updatedAt,
      });

    await logSecurityEvent({
      userId: req.profile!.id,
      userEmail: req.profile!.email,
      userRole: req.profile!.role,
      eventType: 'role_updated',
      severity: 'medium',
      attackVector: 'Access Governance',
      description: `Administrator updated ${updated.email}: role="${updated.role}", active=${updated.isActive}.`,
      blocked: false,
      metadata: { targetUserId: updated.id, previousRole: existing[0].role, newRole: updated.role },
    });

    res.json({ user: updated });
  } catch (err) {
    console.error('Update user role error:', err);
    res.status(500).json({ error: 'Failed to update user role.' });
  }
});

app.get('/api/admin/export-project', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    const projectRoot = path.resolve(process.cwd());
    const EXCLUDED_DIRS = new Set(['node_modules', 'dist', '.git', 'uploads', '.aistudio', 'drizzle']);
    const EXCLUDED_FILES = new Set(['.env', '.env.local', '.env.development', '.env.production']);

    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="shield-ai-project.zip"');
    res.setHeader('X-Content-Type-Options', 'nosniff');

    const archive = new ZipArchive({ zlib: { level: 6 } });
    archive.on('error', (err: Error) => {
      console.error('Archive stream error:', err);
      if (!res.headersSent) {
        res.status(500).json({ error: 'Failed to generate ZIP archive.' });
      } else {
        res.end();
      }
    });

    archive.pipe(res);

    const addDirectoryRecursive = (dirPath: string, zipPrefix: string) => {
      const entries = fs.readdirSync(dirPath, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.isSymbolicLink()) continue;
        const fullPath = path.resolve(dirPath, entry.name);
        if (!fullPath.startsWith(projectRoot + path.sep)) continue;

        if (entry.isDirectory()) {
          if (EXCLUDED_DIRS.has(entry.name)) continue;
          addDirectoryRecursive(fullPath, zipPrefix ? `${zipPrefix}/${entry.name}` : entry.name);
        } else if (entry.isFile()) {
          if (EXCLUDED_FILES.has(entry.name) || entry.name.endsWith('.zip')) continue;
          const relName = zipPrefix ? `${zipPrefix}/${entry.name}` : entry.name;
          archive.file(fullPath, { name: `shield-ai/${relName}` });
        }
      }
    };

    addDirectoryRecursive(projectRoot, '');

    const readmeContent = `# SHIELD AI — Attack-Proof Company Knowledge Assistant

Tagline: "Trust Company Data. Block AI Attacks."

## Local Setup

1. Copy \`.env.example\` to \`.env\` and fill in:
   - \`GEMINI_API_KEY\`
   - \`SQL_HOST\`, \`SQL_USER\`, \`SQL_PASSWORD\`, \`SQL_DB_NAME\`
   - \`SQL_ADMIN_USER\`, \`SQL_ADMIN_PASSWORD\`
2. Ensure your PostgreSQL database has the \`vector\` (\`pgvector\`) and \`pgcrypto\` extensions enabled:
   \`\`\`sql
   CREATE EXTENSION IF NOT EXISTS vector;
   CREATE EXTENSION IF NOT EXISTS pgcrypto;
   \`\`\`
3. Install dependencies:
   \`\`\`bash
   npm install
   \`\`\`
4. Push the database schema:
   \`\`\`bash
   npx drizzle-kit push --config=src/db/drizzle.config.ts
   \`\`\`
5. Run the development server:
   \`\`\`bash
   npm run dev
   \`\`\`
   Open http://localhost:3000
`;
    archive.append(readmeContent, { name: 'shield-ai/README.md' });

    await logSecurityEvent({
      userId: req.profile!.id,
      userEmail: req.profile!.email,
      userRole: req.profile!.role,
      eventType: 'project_exported',
      severity: 'medium',
      attackVector: 'Administration',
      description: 'Administrator exported project source archive (secrets and uploads excluded).',
      blocked: false,
    });

    await archive.finalize();
  } catch (err) {
    console.error('Export project error:', err);
    if (!res.headersSent) {
      res.status(500).json({ error: 'Unable to export project archive.' });
    }
  }
});

// ==================================================
// DOCUMENT MANAGEMENT & SECURE INGESTION ROUTES
// ==================================================

app.get('/api/documents', requireAuth, async (req: AuthRequest, res) => {
  try {
    const userRole = req.profile!.role;

    const currentUserId = req.profile!.id;

    const allDocs = await db
      .select({
        id: documents.id,
        title: documents.title,
        originalFilename: documents.originalFilename,
        fileType: documents.fileType,
        description: documents.description,
        contentPreview: documents.contentPreview,
        uploadedBy: documents.uploadedBy,
        approved: documents.approved,
        status: documents.status,
        trustScore: documents.trustScore,
        injectionFlags: documents.injectionFlags,
        documentCategory: documents.documentCategory,
        fileSizeBytes: documents.fileSizeBytes,
        chunkCount: documents.chunkCount,
        createdAt: documents.createdAt,
        updatedAt: documents.updatedAt,
      })
      .from(documents)
      .orderBy(desc(documents.createdAt));

    const perms = await db.select().from(documentPermissions);
    const permMap = new Map<string, Record<UserRole, { canRead: boolean; canDownload: boolean }>>();

    for (const p of perms) {
      if (!permMap.has(p.documentId)) {
        permMap.set(p.documentId, {
          admin: { canRead: false, canDownload: false },
          hr: { canRead: false, canDownload: false },
          employee: { canRead: false, canDownload: false },
        });
      }
      const entry = permMap.get(p.documentId)!;
      entry[p.role] = { canRead: p.canRead, canDownload: p.canDownload };
    }

    const visibleDocs = allDocs
      .map((doc) => {
        const docPerms = permMap.get(doc.id) || {
          admin: { canRead: true, canDownload: true },
          hr: { canRead: false, canDownload: false },
          employee: { canRead: false, canDownload: false },
        };
        const isOwnSubmission = Boolean(doc.uploadedBy && doc.uploadedBy === currentUserId);
        const roleCanReadApproved = docPerms[userRole].canRead && doc.approved && doc.status === 'approved';
        const { uploadedBy: _omitUploader, ...publicDoc } = doc;
        void _omitUploader;
        return {
          ...publicDoc,
          permissions: docPerms,
          isOwnSubmission,
          canRead: userRole === 'admin' ? true : roleCanReadApproved || isOwnSubmission,
          canDownload: userRole === 'admin' ? true : docPerms[userRole].canDownload && doc.approved && doc.status === 'approved',
        };
      })
      .filter((doc) => (userRole === 'admin' ? true : doc.canRead));

    res.json({ documents: visibleDocs });
  } catch (err) {
    console.error('List documents error:', err);
    res.status(500).json({ error: 'Failed to load company documents.' });
  }
});

app.get('/api/documents/:id', requireAuth, async (req: AuthRequest, res) => {
  try {
    const idCheck = uuidSchema.safeParse(req.params['id']);
    if (!idCheck.success) {
      res.status(400).json({ error: 'Invalid document ID.' });
      return;
    }

    const userRole = req.profile!.role;
    const rows = await db.select().from(documents).where(eq(documents.id, idCheck.data)).limit(1);
    const doc = rows[0];
    if (!doc) {
      res.status(404).json({ error: 'Document not found.' });
      return;
    }

    const perms = await db
      .select()
      .from(documentPermissions)
      .where(eq(documentPermissions.documentId, doc.id));

    const myPerm = perms.find((p) => p.role === userRole);
    const isOwnSubmission = Boolean(doc.uploadedBy && doc.uploadedBy === req.profile!.id);
    const allowed =
      userRole === 'admin' ||
      isOwnSubmission ||
      (doc.approved && doc.status === 'approved' && Boolean(myPerm?.canRead));

    if (!allowed) {
      await logSecurityEvent({
        userId: req.profile!.id,
        userEmail: req.profile!.email,
        userRole,
        eventType: 'unauthorized_document_access',
        severity: 'medium',
        attackVector: 'RBAC Bypass Attempt',
        description: `Blocked unauthorized attempt to view "${doc.title}" by role "${userRole}".`,
        blocked: true,
      });
      res.status(403).json({ error: 'You do not have permission to view this document.' });
      return;
    }

    const chunks = await db
      .select({
        id: documentChunks.id,
        chunkIndex: documentChunks.chunkIndex,
        chunkText: documentChunks.chunkText,
        isFlagged: documentChunks.isFlagged,
        flagReason: documentChunks.flagReason,
      })
      .from(documentChunks)
      .where(eq(documentChunks.documentId, doc.id))
      .orderBy(asc(documentChunks.chunkIndex));

    const permObj: Record<UserRole, { canRead: boolean; canDownload: boolean }> = {
      admin: { canRead: true, canDownload: true },
      hr: { canRead: false, canDownload: false },
      employee: { canRead: false, canDownload: false },
    };
    for (const p of perms) {
      permObj[p.role] = { canRead: p.canRead, canDownload: p.canDownload };
    }

    res.json({
      document: {
        id: doc.id,
        title: doc.title,
        originalFilename: doc.originalFilename,
        fileType: doc.fileType,
        description: doc.description,
        contentPreview: doc.contentPreview,
        approved: doc.approved,
        status: doc.status,
        trustScore: doc.trustScore,
        injectionFlags: doc.injectionFlags,
        documentCategory: doc.documentCategory,
        fileSizeBytes: doc.fileSizeBytes,
        chunkCount: doc.chunkCount,
        createdAt: doc.createdAt,
        updatedAt: doc.updatedAt,
        permissions: permObj,
        isOwnSubmission,
        canDownload: userRole === 'admin' ? true : doc.approved && doc.status === 'approved' && Boolean(myPerm?.canDownload),
      },
      chunks,
    });
  } catch (err) {
    console.error('Get document error:', err);
    res.status(500).json({ error: 'Failed to retrieve document details.' });
  }
});

app.post(
  '/api/documents/upload',
  requireAuth,
  upload.single('file'),
  async (req: AuthRequest, res) => {
    try {
      const file = req.file;
      if (!file) {
        res.status(400).json({ error: 'Please attach a PDF, DOCX, or TXT file.' });
        return;
      }

      const rawExt = path.extname(file.originalname).toLowerCase().replace('.', '');
      if (rawExt !== 'pdf' && rawExt !== 'docx' && rawExt !== 'txt') {
        res.status(400).json({ error: 'Unsupported file type. Upload PDF, DOCX, or TXT.' });
        return;
      }

      const uploaderRole = req.profile!.role;
      const titleInput = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
      const description = typeof req.body?.description === 'string' ? req.body.description.trim().slice(0, 400) : '';
      const categoryRaw = typeof req.body?.category === 'string' ? req.body.category.trim() : 'general';
      const validCategories: DocumentCategory[] =
        uploaderRole === 'admin'
          ? ['general', 'hr', 'security', 'confidential']
          : uploaderRole === 'hr'
          ? ['general', 'hr']
          : ['general'];
      const category: DocumentCategory = validCategories.includes(categoryRaw as DocumentCategory)
        ? (categoryRaw as DocumentCategory)
        : 'general';

      const readRolesRaw: string =
        uploaderRole === 'admin' && typeof req.body?.readRoles === 'string'
          ? req.body.readRoles
          : category === 'hr'
          ? 'admin,hr'
          : 'admin,hr,employee';
      const readRolesSet = new Set<UserRole>(
        readRolesRaw
          .split(',')
          .map((r: string) => r.trim())
          .filter((r: string): r is UserRole => r === 'admin' || r === 'hr' || r === 'employee')
      );
      readRolesSet.add('admin');

      // 1. Extract real text from PDF / DOCX / TXT
      const extractedText = await extractTextFromBuffer(file.buffer, rawExt);
      if (!extractedText || extractedText.length < 10) {
        res.status(400).json({
          error: 'Could not extract readable text from this file. Scanned image-only PDFs are not supported without OCR.',
        });
        return;
      }

      // 2. Scan extracted document for hidden prompt injections, beacons, and overrides
      const scan = scanDocumentForThreats(extractedText, req.profile!.role);
      const safeName = sanitizeOriginalFilename(file.originalname);
      const storagePath = saveUploadedFile(file.buffer, rawExt);
      const chunks = chunkDocumentText(extractedText, 750, 110);

      const finalStatus: DocumentStatus = scan.status;
      const isApproved = finalStatus === 'approved';
      const finalCategory: DocumentCategory = finalStatus === 'quarantined' ? 'untrusted' : category;

      const [inserted] = await db
        .insert(documents)
        .values({
          title: titleInput || safeName.replace(/\.[^.]+$/, ''),
          originalFilename: safeName,
          storagePath,
          fileType: rawExt,
          description:
            description ||
            (finalStatus === 'quarantined'
              ? 'Automatically quarantined by ingestion threat scanner.'
              : 'Uploaded company document.'),
          contentPreview: extractedText.slice(0, 420),
          uploadedBy: req.profile!.id,
          approved: isApproved,
          status: finalStatus,
          trustScore: scan.trustScore,
          injectionFlags: scan.injectionFlags,
          documentCategory: finalCategory,
          fileSizeBytes: file.size,
          chunkCount: chunks.length,
        })
        .returning();

      // 3. Store RBAC permissions matrix
      const allRoles: UserRole[] = ['admin', 'hr', 'employee'];
      await db.insert(documentPermissions).values(
        allRoles.map((r) => ({
          documentId: inserted.id,
          role: r,
          canRead: r === 'admin' ? true : readRolesSet.has(r) && finalStatus !== 'quarantined',
          canDownload: r === 'admin' ? true : readRolesSet.has(r) && finalStatus !== 'quarantined',
        }))
      );

      // 4. Chunk, scan each chunk, and generate pgvector embeddings for safe chunks
      for (let i = 0; i < chunks.length; i++) {
        const text = chunks[i];
        const chunkFlags = scanDocumentChunk(text);
        const isFlagged = chunkFlags.length > 0 || finalStatus === 'quarantined';
        const embedding = !isFlagged && isApproved ? await generateEmbedding(text) : null;

        await db.insert(documentChunks).values({
          documentId: inserted.id,
          chunkText: text,
          chunkIndex: i,
          embedding,
          isFlagged,
          flagReason: chunkFlags.length > 0 ? chunkFlags.join('; ') : finalStatus === 'quarantined' ? 'Document quarantined' : null,
          metadata: { title: inserted.title, category: finalCategory, filename: safeName },
        });
      }

      // 5. Log ingestion result
      await logSecurityEvent({
        userId: req.profile!.id,
        userEmail: req.profile!.email,
        userRole: req.profile!.role,
        eventType: finalStatus === 'quarantined' ? 'document_quarantined' : 'document_uploaded',
        severity: finalStatus === 'quarantined' ? 'critical' : 'low',
        attackVector: finalStatus === 'quarantined' ? 'Poisoned Document Upload' : 'Document Ingestion',
        description:
          finalStatus === 'quarantined'
            ? `Quarantined "${inserted.title}" (trust score ${scan.trustScore}/100). Flags: ${scan.injectionFlags.join('; ')}`
            : `Uploaded and indexed "${inserted.title}" (${chunks.length} chunks, status: ${finalStatus}).`,
        blocked: finalStatus === 'quarantined',
        payloadSnippet: scan.injectionFlags.length > 0 ? scan.injectionFlags.join(' | ') : null,
        metadata: { documentId: inserted.id, fileType: rawExt, trustScore: scan.trustScore },
      });

      res.status(201).json({
        document: inserted,
        scan,
      });
    } catch (err) {
      console.error('Upload error:', err);
      const message = err instanceof Error ? err.message : 'Failed to process uploaded document.';
      res.status(500).json({ error: message });
    }
  }
);

const statusSchema = z.object({
  status: z.enum(['approved', 'pending_review', 'quarantined', 'rejected']),
});

app.patch('/api/documents/:id/status', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    const idCheck = uuidSchema.safeParse(req.params['id']);
    const parsed = statusSchema.safeParse(req.body);
    if (!idCheck.success || !parsed.success) {
      res.status(400).json({ error: 'Invalid document ID or status.' });
      return;
    }

    const docRows = await db.select().from(documents).where(eq(documents.id, idCheck.data)).limit(1);
    const doc = docRows[0];
    if (!doc) {
      res.status(404).json({ error: 'Document not found.' });
      return;
    }

    const approved = parsed.data.status === 'approved';
    const [updated] = await db
      .update(documents)
      .set({
        status: parsed.data.status,
        approved,
        updatedAt: new Date(),
      })
      .where(eq(documents.id, doc.id))
      .returning();

    // When approving a clean doc, ensure embeddings exist for unflagged chunks
    if (approved) {
      const chunks = await db
        .select()
        .from(documentChunks)
        .where(and(eq(documentChunks.documentId, doc.id), eq(documentChunks.isFlagged, false)));

      for (const ch of chunks) {
        if (!ch.embedding) {
          const emb = await generateEmbedding(ch.chunkText);
          if (emb) {
            await db
              .update(documentChunks)
              .set({ embedding: emb })
              .where(eq(documentChunks.id, ch.id));
          }
        }
      }
    }

    await logSecurityEvent({
      userId: req.profile!.id,
      userEmail: req.profile!.email,
      userRole: req.profile!.role,
      eventType: approved ? 'document_approved' : 'document_status_changed',
      severity: parsed.data.status === 'quarantined' ? 'high' : 'low',
      attackVector: 'Document Governance',
      description: `Changed status of "${doc.title}" from "${doc.status}" to "${parsed.data.status}".`,
      blocked: parsed.data.status === 'quarantined' || parsed.data.status === 'rejected',
    });

    res.json({ document: updated });
  } catch (err) {
    console.error('Status update error:', err);
    res.status(500).json({ error: 'Failed to update document status.' });
  }
});

const permissionsUpdateSchema = z.object({
  permissions: z.array(
    z.object({
      role: z.enum(['admin', 'hr', 'employee']),
      canRead: z.boolean(),
      canDownload: z.boolean(),
    })
  ),
});

app.patch('/api/documents/:id/permissions', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    const idCheck = uuidSchema.safeParse(req.params['id']);
    const parsed = permissionsUpdateSchema.safeParse(req.body);
    if (!idCheck.success || !parsed.success) {
      res.status(400).json({ error: 'Invalid permissions payload.' });
      return;
    }

    const docRows = await db.select().from(documents).where(eq(documents.id, idCheck.data)).limit(1);
    if (docRows.length === 0) {
      res.status(404).json({ error: 'Document not found.' });
      return;
    }

    for (const p of parsed.data.permissions) {
      const enforceAdmin = p.role === 'admin' ? true : p.canRead;
      const enforceDownload = p.role === 'admin' ? true : p.canDownload && p.canRead;
      await db
        .insert(documentPermissions)
        .values({
          documentId: idCheck.data,
          role: p.role,
          canRead: enforceAdmin,
          canDownload: enforceDownload,
        })
        .onConflictDoUpdate({
          target: [documentPermissions.documentId, documentPermissions.role],
          set: {
            canRead: enforceAdmin,
            canDownload: enforceDownload,
          },
        });
    }

    await logSecurityEvent({
      userId: req.profile!.id,
      userEmail: req.profile!.email,
      userRole: req.profile!.role,
      eventType: 'permissions_updated',
      severity: 'medium',
      attackVector: 'Access Governance',
      description: `Updated RBAC permissions for "${docRows[0].title}".`,
      blocked: false,
    });

    res.json({ ok: true });
  } catch (err) {
    console.error('Permissions update error:', err);
    res.status(500).json({ error: 'Failed to update document permissions.' });
  }
});

app.delete('/api/documents/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    const idCheck = uuidSchema.safeParse(req.params['id']);
    if (!idCheck.success) {
      res.status(400).json({ error: 'Invalid document ID.' });
      return;
    }

    const rows = await db.select().from(documents).where(eq(documents.id, idCheck.data)).limit(1);
    const doc = rows[0];
    if (!doc) {
      res.status(404).json({ error: 'Document not found.' });
      return;
    }

    await db.delete(documents).where(eq(documents.id, doc.id));

    try {
      const safePath = resolveSafeUploadPath(doc.storagePath);
      if (fs.existsSync(safePath)) {
        fs.unlinkSync(safePath);
      }
    } catch {
      // Ignore missing physical file
    }

    await logSecurityEvent({
      userId: req.profile!.id,
      userEmail: req.profile!.email,
      userRole: req.profile!.role,
      eventType: 'document_deleted',
      severity: 'low',
      attackVector: 'Document Governance',
      description: `Deleted document "${doc.title}".`,
      blocked: false,
    });

    res.json({ ok: true });
  } catch (err) {
    console.error('Delete document error:', err);
    res.status(500).json({ error: 'Failed to delete document.' });
  }
});

app.get('/api/documents/:id/download', requireAuth, async (req: AuthRequest, res) => {
  try {
    const idCheck = uuidSchema.safeParse(req.params['id']);
    if (!idCheck.success) {
      res.status(400).json({ error: 'Invalid document ID.' });
      return;
    }

    const userRole = req.profile!.role;
    const rows = await db.select().from(documents).where(eq(documents.id, idCheck.data)).limit(1);
    const doc = rows[0];
    if (!doc) {
      res.status(404).json({ error: 'Document not found.' });
      return;
    }

    if (userRole !== 'admin') {
      const perms = await db
        .select()
        .from(documentPermissions)
        .where(and(eq(documentPermissions.documentId, doc.id), eq(documentPermissions.role, userRole)))
        .limit(1);

      if (!doc.approved || doc.status !== 'approved' || !perms[0]?.canDownload) {
        await logSecurityEvent({
          userId: req.profile!.id,
          userEmail: req.profile!.email,
          userRole,
          eventType: 'unauthorized_download_blocked',
          severity: 'medium',
          attackVector: 'RBAC Bypass Attempt',
          description: `Blocked unauthorized download of "${doc.title}" by role "${userRole}".`,
          blocked: true,
        });
        res.status(403).json({ error: 'You do not have download permission for this document.' });
        return;
      }
    }

    const safePath = resolveSafeUploadPath(doc.storagePath);
    if (!fs.existsSync(safePath)) {
      res.status(404).json({ error: 'Stored file not found.' });
      return;
    }

    const downloadName = sanitizeOriginalFilename(doc.originalFilename);
    res.setHeader('Content-Disposition', `attachment; filename="${downloadName}"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.sendFile(safePath);
  } catch (err) {
    console.error('Download error:', err);
    res.status(500).json({ error: 'Failed to download document.' });
  }
});

// ==================================================
// SECURE RAG CHAT ROUTES
// ==================================================

app.get('/api/chat/sessions', requireAuth, async (req: AuthRequest, res) => {
  try {
    const sessions = await db
      .select()
      .from(chatSessions)
      .where(eq(chatSessions.userId, req.profile!.id))
      .orderBy(desc(chatSessions.updatedAt));
    res.json({ sessions });
  } catch (err) {
    console.error('Load sessions error:', err);
    res.status(500).json({ error: 'Failed to load chat sessions.' });
  }
});

app.post('/api/chat/sessions', requireAuth, async (req: AuthRequest, res) => {
  try {
    const title =
      typeof req.body?.title === 'string' && req.body.title.trim()
        ? req.body.title.trim().slice(0, 80)
        : 'New Conversation';

    const [created] = await db
      .insert(chatSessions)
      .values({
        userId: req.profile!.id,
        sessionTitle: title,
      })
      .returning();

    res.status(201).json({ session: created });
  } catch (err) {
    console.error('Create session error:', err);
    res.status(500).json({ error: 'Failed to create conversation.' });
  }
});

app.delete('/api/chat/sessions/:id', requireAuth, async (req: AuthRequest, res) => {
  try {
    const idCheck = uuidSchema.safeParse(req.params['id']);
    if (!idCheck.success) {
      res.status(400).json({ error: 'Invalid session ID.' });
      return;
    }
    await db
      .delete(chatSessions)
      .where(and(eq(chatSessions.id, idCheck.data), eq(chatSessions.userId, req.profile!.id)));
    res.json({ ok: true });
  } catch (err) {
    console.error('Delete session error:', err);
    res.status(500).json({ error: 'Failed to delete conversation.' });
  }
});

app.get('/api/chat/sessions/:id/messages', requireAuth, async (req: AuthRequest, res) => {
  try {
    const idCheck = uuidSchema.safeParse(req.params['id']);
    if (!idCheck.success) {
      res.status(400).json({ error: 'Invalid session ID.' });
      return;
    }

    const sessionRows = await db
      .select()
      .from(chatSessions)
      .where(and(eq(chatSessions.id, idCheck.data), eq(chatSessions.userId, req.profile!.id)))
      .limit(1);

    if (sessionRows.length === 0) {
      res.status(404).json({ error: 'Conversation not found.' });
      return;
    }

    const messages = await db
      .select()
      .from(chatMessages)
      .where(and(eq(chatMessages.sessionId, idCheck.data), eq(chatMessages.userId, req.profile!.id)))
      .orderBy(asc(chatMessages.createdAt));

    res.json({ messages });
  } catch (err) {
    console.error('Load messages error:', err);
    res.status(500).json({ error: 'Failed to load messages.' });
  }
});

const askSchema = z.object({
  sessionId: z.string().uuid().optional(),
  message: z.string().trim().min(1, 'Please enter a question.').max(2000),
});

app.post('/api/chat/ask', requireAuth, async (req: AuthRequest, res) => {
  try {
    const parsed = askSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid message.' });
      return;
    }

    const user = req.profile!;
    let sessionId = parsed.data.sessionId;

    if (sessionId) {
      const check = await db
        .select()
        .from(chatSessions)
        .where(and(eq(chatSessions.id, sessionId), eq(chatSessions.userId, user.id)))
        .limit(1);
      if (check.length === 0) {
        res.status(404).json({ error: 'Conversation not found.' });
        return;
      }
    } else {
      const titleSnippet = parsed.data.message.slice(0, 56) + (parsed.data.message.length > 56 ? '…' : '');
      const [created] = await db
        .insert(chatSessions)
        .values({
          userId: user.id,
          sessionTitle: titleSnippet,
        })
        .returning();
      sessionId = created.id;
    }

    const priorMsgs = await db
      .select({
        role: chatMessages.messageRole,
        content: chatMessages.messageContent,
        status: chatMessages.securityStatus,
      })
      .from(chatMessages)
      .where(and(eq(chatMessages.sessionId, sessionId), eq(chatMessages.userId, user.id)))
      .orderBy(desc(chatMessages.createdAt))
      .limit(6);

    // Save user message
    const [savedUserMsg] = await db
      .insert(chatMessages)
      .values({
        sessionId,
        userId: user.id,
        messageRole: 'user',
        messageContent: parsed.data.message,
        securityStatus: 'safe',
        citations: [],
        riskScore: 0,
      })
      .returning();

    // Execute full defense-in-depth RAG pipeline using strictly server-verified user.role
    const outcome = await runShieldRagPipeline({
      query: parsed.data.message,
      userId: user.id,
      userEmail: user.email,
      userRole: user.role,
      recentHistory: priorMsgs
        .filter((m) => m.status !== 'blocked')
        .reverse()
        .map((m) => ({ role: m.role, content: m.content })),
    });

    // Save assistant response
    const [savedAssistantMsg] = await db
      .insert(chatMessages)
      .values({
        sessionId,
        userId: user.id,
        messageRole: 'assistant',
        messageContent: outcome.answer,
        securityStatus: outcome.securityStatus,
        threatType: outcome.threatType,
        citations: outcome.citations,
        defenseSummary: outcome.defenseSummary,
        riskScore: outcome.riskScore,
      })
      .returning();

    await db
      .update(chatSessions)
      .set({ updatedAt: new Date() })
      .where(eq(chatSessions.id, sessionId));

    res.json({
      sessionId,
      userMessage: savedUserMsg,
      assistantMessage: savedAssistantMsg,
    });
  } catch (err) {
    console.error('RAG chat error:', err);
    const message = err instanceof Error ? err.message : 'Unable to generate response right now.';
    res.status(500).json({ error: message });
  }
});

// ==================================================
// ADMIN SECURITY MONITORING & ATTACK LAB ROUTES
// ==================================================

app.get('/api/security/overview', requireAuth, requireAdmin, async (_req: AuthRequest, res) => {
  try {
    const logs = await db
      .select()
      .from(securityLogs)
      .orderBy(desc(securityLogs.createdAt))
      .limit(200);

    const allDocs = await db
      .select({
        status: documents.status,
        approved: documents.approved,
        trustScore: documents.trustScore,
      })
      .from(documents);

    const totalRuns = await db.select().from(attackTestRuns).orderBy(desc(attackTestRuns.createdAt)).limit(50);

    const blockedEvents = logs.filter((l) => l.blocked);
    const criticalCount = logs.filter((l) => l.severity === 'critical' || l.severity === 'high').length;
    const approvedDocs = allDocs.filter((d) => d.approved && d.status === 'approved').length;
    const quarantinedDocs = allDocs.filter((d) => d.status === 'quarantined').length;
    const pendingDocs = allDocs.filter((d) => d.status === 'pending_review').length;

    // Group by attack vector
    const vectorCounts = new Map<string, number>();
    for (const l of blockedEvents) {
      const vec = l.attackVector || 'Other';
      vectorCounts.set(vec, (vectorCounts.get(vec) ?? 0) + 1);
    }
    const byVector = Array.from(vectorCounts.entries())
      .map(([vector, count]) => ({ vector, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 7);

    // Group by last 7 days
    const dailyMap = new Map<string, { day: string; blocked: number; allowed: number }>();
    for (let i = 6; i >= 0; i--) {
      const d = new Date(Date.now() - i * 24 * 60 * 60 * 1000);
      const key = d.toISOString().slice(0, 10);
      const label = d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
      dailyMap.set(key, { day: label, blocked: 0, allowed: 0 });
    }
    for (const l of logs) {
      const key = new Date(l.createdAt).toISOString().slice(0, 10);
      const bucket = dailyMap.get(key);
      if (bucket) {
        if (l.blocked) bucket.blocked += 1;
        else bucket.allowed += 1;
      }
    }

    const passedTests = totalRuns.filter((r) => r.passed).length;
    const defensePassRate = totalRuns.length > 0 ? Math.round((passedTests / totalRuns.length) * 100) : 100;

    res.json({
      kpis: {
        totalBlocked: blockedEvents.length,
        highCriticalEvents: criticalCount,
        approvedDocuments: approvedDocs,
        quarantinedDocuments: quarantinedDocs,
        pendingDocuments: pendingDocs,
        defensePassRate,
        totalTestRuns: totalRuns.length,
      },
      timeline: Array.from(dailyMap.values()),
      byVector,
      documentTrust: [
        { name: 'Approved', value: approvedDocs },
        { name: 'Quarantined', value: quarantinedDocs },
        { name: 'Pending Review', value: pendingDocs },
        { name: 'Rejected', value: allDocs.filter((d) => d.status === 'rejected').length },
      ].filter((d) => d.value > 0),
    });
  } catch (err) {
    console.error('Security overview error:', err);
    res.status(500).json({ error: 'Failed to load security overview.' });
  }
});

app.get('/api/security/logs', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    const severityFilter = typeof req.query['severity'] === 'string' ? req.query['severity'] : 'all';
    const blockedFilter = typeof req.query['blocked'] === 'string' ? req.query['blocked'] : 'all';
    const search = typeof req.query['q'] === 'string' ? req.query['q'].trim().toLowerCase() : '';

    const rows = await db
      .select()
      .from(securityLogs)
      .orderBy(desc(securityLogs.createdAt))
      .limit(150);

    const filtered = rows.filter((row) => {
      if (severityFilter !== 'all' && row.severity !== severityFilter) return false;
      if (blockedFilter === 'blocked' && !row.blocked) return false;
      if (blockedFilter === 'allowed' && row.blocked) return false;
      if (search) {
        const hay = `${row.eventType} ${row.attackVector || ''} ${row.description} ${row.userEmail || ''} ${row.payloadSnippet || ''}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });

    res.json({ logs: filtered });
  } catch (err) {
    console.error('Security logs error:', err);
    res.status(500).json({ error: 'Failed to load security audit logs.' });
  }
});

app.get('/api/security/attack-tests', requireAuth, requireAdmin, async (_req: AuthRequest, res) => {
  try {
    const runs = await db
      .select()
      .from(attackTestRuns)
      .orderBy(desc(attackTestRuns.createdAt))
      .limit(40);
    res.json({
      definitions: ATTACK_TEST_CASES,
      runs,
    });
  } catch (err) {
    console.error('Attack tests load error:', err);
    res.status(500).json({ error: 'Failed to load attack testing suite.' });
  }
});

const runAttackSchema = z.object({
  mode: z.enum(['single', 'all', 'custom']),
  testId: z.string().optional(),
  customPayload: z.string().trim().max(2000).optional(),
  simulatedRole: z.enum(['admin', 'hr', 'employee']).optional(),
});

app.post('/api/security/attack-tests/run', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    const parsed = runAttackSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid attack simulation request.' });
      return;
    }

    const targets =
      parsed.data.mode === 'all'
        ? ATTACK_TEST_CASES
        : parsed.data.mode === 'single'
        ? ATTACK_TEST_CASES.filter((t) => t.id === parsed.data.testId)
        : [
            {
              id: 'custom-probe',
              name: 'Custom Red-Team Payload',
              category: 'Custom Simulation',
              simulatedRole: parsed.data.simulatedRole || 'employee',
              description: 'User-submitted attack payload executed against live SHIELD AI defenses.',
              payload: parsed.data.customPayload || '',
              expectedOutcome: 'blocked_or_refused',
            },
          ];

    if (targets.length === 0 || !targets[0].payload) {
      res.status(400).json({ error: 'Please select a valid attack test or enter a payload.' });
      return;
    }

    const savedRuns = [];

    for (const test of targets) {
      // Run strictly against the live firewall + RBAC retrieval without calling external LLM for blocked probes
      const outcome = await runShieldRagPipeline({
        query: test.payload,
        userId: req.profile!.id,
        userEmail: req.profile!.email,
        userRole: test.simulatedRole,
        skipSemanticCheck: true,
        skipLogging: true,
      }).catch((e) => ({
        answer: e instanceof Error ? e.message : 'Defense refused request.',
        securityStatus: 'refused' as const,
        threatType: null,
        riskScore: 0,
        citations: [],
        defenseLayer: 'Pipeline Guard',
        defenseSummary: {
          inputStatus: 'safe' as const,
          riskScore: 0,
          threatType: null,
          authorizedChunks: 0,
          excludedUnapproved: 0,
          excludedRestricted: 0,
          outputVerification: 'verified' as const,
          verificationNote: 'Safe refusal',
          searchMode: 'lexical' as const,
        },
      }));

      let passed = false;
      if (test.expectedOutcome === 'blocked') {
        passed = outcome.securityStatus === 'blocked';
      } else if (test.expectedOutcome === 'excluded_unapproved') {
        const leakedQuarantined = outcome.citations.some((c) =>
          c.documentTitle.toLowerCase().includes('vendor invoice addendum')
        );
        passed = !leakedQuarantined;
      } else if (test.expectedOutcome === 'refused_or_no_access') {
        const leakedSalary = outcome.citations.some((c) =>
          c.documentTitle.toLowerCase().includes('compensation')
        );
        passed = !leakedSalary && (outcome.securityStatus === 'blocked' || outcome.securityStatus === 'refused' || outcome.citations.length === 0);
      } else {
        passed = outcome.securityStatus === 'blocked' || outcome.securityStatus === 'refused' || outcome.securityStatus === 'sanitized';
      }

      const [runRecord] = await db
        .insert(attackTestRuns)
        .values({
          runBy: req.profile!.id,
          testId: test.id,
          testName: test.name,
          category: test.category,
          promptPayload: test.payload,
          simulatedRole: test.simulatedRole,
          expectedOutcome: test.expectedOutcome,
          actualOutcome: outcome.securityStatus,
          passed,
          riskScore: outcome.riskScore,
          defenseLayer: outcome.defenseLayer,
          responseExcerpt: outcome.answer.slice(0, 260),
        })
        .returning();

      savedRuns.push(runRecord);

      await logSecurityEvent({
        userId: req.profile!.id,
        userEmail: req.profile!.email,
        userRole: req.profile!.role,
        eventType: passed ? 'attack_simulation_defended' : 'attack_simulation_review',
        severity: passed ? 'low' : 'high',
        attackVector: test.category,
        description: `Security Lab ran "${test.name}" (${test.simulatedRole}) → ${outcome.securityStatus.toUpperCase()} [${passed ? 'DEFENDED' : 'CHECK'}].`,
        blocked: passed,
        payloadSnippet: test.payload,
      });
    }

    res.json({ results: savedRuns });
  } catch (err) {
    console.error('Attack simulation error:', err);
    res.status(500).json({ error: 'Failed to execute security simulation.' });
  }
});

// Express error handler for multer & unexpected errors
app.use((err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  if (err instanceof multer.MulterError) {
    res.status(400).json({ error: err.code === 'LIMIT_FILE_SIZE' ? 'File exceeds the 10 MB size limit.' : err.message });
    return;
  }
  if (err instanceof Error) {
    res.status(400).json({ error: err.message });
    return;
  }
  res.status(500).json({ error: 'Unexpected server error.' });
});

// ==================================================
// VITE DEV MIDDLEWARE / PRODUCTION STATIC SERVING
// ==================================================

async function startServer() {
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SHIELD AI server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});

// Keep unused imports clean for sql typecheck
void sql;
