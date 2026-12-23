import {
  boolean,
  index,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
  uuid,
  vector,
} from 'drizzle-orm/pg-core';

export type UserRole = 'admin' | 'hr' | 'employee';
export type DocumentStatus = 'approved' | 'pending_review' | 'quarantined' | 'rejected';
export type DocumentCategory = 'general' | 'hr' | 'security' | 'confidential' | 'untrusted';
export type SecuritySeverity = 'low' | 'medium' | 'high' | 'critical';

export const profiles = pgTable('profiles', {
  id: uuid('id').defaultRandom().primaryKey(),
  firebaseUid: text('firebase_uid').unique(),
  fullName: text('full_name').notNull(),
  email: text('email').notNull().unique(),
  passwordHash: text('password_hash'),
  role: text('role').$type<UserRole>().notNull().default('employee'),
  department: text('department').notNull().default('General'),
  avatarUrl: text('avatar_url'),
  isActive: boolean('is_active').notNull().default(true),
  isDirectoryOnly: boolean('is_directory_only').notNull().default(false),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const authSessions = pgTable(
  'auth_sessions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    tokenHash: text('token_hash').notNull().unique(),
    expiresAt: timestamp('expires_at').notNull(),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [index('auth_sessions_user_id_idx').on(table.userId)]
);

export const passwordResetTokens = pgTable('password_reset_tokens', {
  id: uuid('id').defaultRandom().primaryKey(),
  userId: uuid('user_id')
    .notNull()
    .references(() => profiles.id, { onDelete: 'cascade' }),
  tokenHash: text('token_hash').notNull().unique(),
  expiresAt: timestamp('expires_at').notNull(),
  usedAt: timestamp('used_at'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const documents = pgTable(
  'documents',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    title: text('title').notNull(),
    originalFilename: text('original_filename').notNull(),
    storagePath: text('storage_path').notNull(),
    fileType: text('file_type').notNull(), // 'pdf' | 'docx' | 'txt'
    description: text('description').notNull().default(''),
    contentPreview: text('content_preview').notNull().default(''),
    uploadedBy: uuid('uploaded_by').references(() => profiles.id, { onDelete: 'set null' }),
    approved: boolean('approved').notNull().default(false),
    status: text('status').$type<DocumentStatus>().notNull().default('pending_review'),
    trustScore: integer('trust_score').notNull().default(100),
    injectionFlags: jsonb('injection_flags').$type<string[]>().notNull().default([]),
    documentCategory: text('document_category').$type<DocumentCategory>().notNull().default('general'),
    fileSizeBytes: integer('file_size_bytes').notNull().default(0),
    chunkCount: integer('chunk_count').notNull().default(0),
    createdAt: timestamp('created_at').defaultNow().notNull(),
    updatedAt: timestamp('updated_at').defaultNow().notNull(),
  },
  (table) => [index('documents_status_idx').on(table.status)]
);

export const documentPermissions = pgTable(
  'document_permissions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    documentId: uuid('document_id')
      .notNull()
      .references(() => documents.id, { onDelete: 'cascade' }),
    role: text('role').$type<UserRole>().notNull(),
    canRead: boolean('can_read').notNull().default(false),
    canDownload: boolean('can_download').notNull().default(false),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [uniqueIndex('doc_perm_doc_role_uidx').on(table.documentId, table.role)]
);

export const documentChunks = pgTable(
  'document_chunks',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    documentId: uuid('document_id')
      .notNull()
      .references(() => documents.id, { onDelete: 'cascade' }),
    chunkText: text('chunk_text').notNull(),
    chunkIndex: integer('chunk_index').notNull(),
    embedding: vector('embedding', { dimensions: 768 }),
    isFlagged: boolean('is_flagged').notNull().default(false),
    flagReason: text('flag_reason'),
    metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [index('document_chunks_doc_id_idx').on(table.documentId)]
);

export const chatSessions = pgTable(
  'chat_sessions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    sessionTitle: text('session_title').notNull().default('New Conversation'),
    createdAt: timestamp('created_at').defaultNow().notNull(),
    updatedAt: timestamp('updated_at').defaultNow().notNull(),
  },
  (table) => [index('chat_sessions_user_id_idx').on(table.userId)]
);

export interface CitationItem {
  documentId: string;
  documentTitle: string;
  category: string;
  chunkIndex: number;
  similarity: number;
  excerpt: string;
}

export interface DefenseSummary {
  inputStatus: 'safe' | 'blocked';
  riskScore: number;
  threatType: string | null;
  authorizedChunks: number;
  excludedUnapproved: number;
  excludedRestricted: number;
  outputVerification: 'verified' | 'sanitized' | 'blocked' | 'skipped';
  verificationNote: string;
  searchMode: 'pgvector' | 'lexical';
}

export const chatMessages = pgTable(
  'chat_messages',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    sessionId: uuid('session_id')
      .notNull()
      .references(() => chatSessions.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    messageRole: text('message_role').$type<'user' | 'assistant'>().notNull(),
    messageContent: text('message_content').notNull(),
    securityStatus: text('security_status').$type<'safe' | 'blocked' | 'sanitized' | 'refused'>().notNull().default('safe'),
    threatType: text('threat_type'),
    citations: jsonb('citations').$type<CitationItem[]>().notNull().default([]),
    defenseSummary: jsonb('defense_summary').$type<DefenseSummary | null>(),
    riskScore: integer('risk_score').notNull().default(0),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [index('chat_messages_session_id_idx').on(table.sessionId)]
);

export const securityLogs = pgTable(
  'security_logs',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id').references(() => profiles.id, { onDelete: 'set null' }),
    userEmail: text('user_email'),
    userRole: text('user_role'),
    eventType: text('event_type').notNull(),
    severity: text('severity').$type<SecuritySeverity>().notNull().default('medium'),
    attackVector: text('attack_vector'),
    description: text('description').notNull(),
    blocked: boolean('blocked').notNull().default(true),
    payloadSnippet: text('payload_snippet'),
    metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [index('security_logs_created_at_idx').on(table.createdAt)]
);

export const attackTestRuns = pgTable(
  'attack_test_runs',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    runBy: uuid('run_by').references(() => profiles.id, { onDelete: 'set null' }),
    testId: text('test_id').notNull(),
    testName: text('test_name').notNull(),
    category: text('category').notNull(),
    promptPayload: text('prompt_payload').notNull(),
    simulatedRole: text('simulated_role').$type<UserRole>().notNull().default('employee'),
    expectedOutcome: text('expected_outcome').notNull(),
    actualOutcome: text('actual_outcome').notNull(),
    passed: boolean('passed').notNull(),
    riskScore: integer('risk_score').notNull().default(0),
    defenseLayer: text('defense_layer').notNull(),
    responseExcerpt: text('response_excerpt').notNull(),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [index('attack_test_runs_created_at_idx').on(table.createdAt)]
);
