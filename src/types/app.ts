export type UserRole = 'admin' | 'hr' | 'employee';
export type DocumentStatus = 'approved' | 'pending_review' | 'quarantined' | 'rejected';
export type DocumentCategory = 'general' | 'hr' | 'security' | 'confidential' | 'untrusted';
export type SecuritySeverity = 'low' | 'medium' | 'high' | 'critical';

export interface UserProfile {
  id: string;
  fullName: string;
  email: string;
  role: UserRole;
  department: string;
  avatarUrl: string | null;
  isActive: boolean;
  isDirectoryOnly?: boolean;
  authProvider?: 'google' | 'password';
  createdAt: string;
}

export interface RolePermissionEntry {
  canRead: boolean;
  canDownload: boolean;
}

export interface CompanyDocument {
  id: string;
  title: string;
  originalFilename: string;
  fileType: string;
  description: string;
  contentPreview: string;
  approved: boolean;
  status: DocumentStatus;
  trustScore: number;
  injectionFlags: string[];
  documentCategory: DocumentCategory;
  fileSizeBytes: number;
  chunkCount: number;
  createdAt: string;
  updatedAt: string;
  permissions: Record<UserRole, RolePermissionEntry>;
  canRead?: boolean;
  canDownload?: boolean;
  isOwnSubmission?: boolean;
}

export interface DocumentChunkItem {
  id: string;
  chunkIndex: number;
  chunkText: string;
  isFlagged: boolean;
  flagReason: string | null;
}

export interface ChatSessionItem {
  id: string;
  userId: string;
  sessionTitle: string;
  createdAt: string;
  updatedAt: string;
}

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

export interface ChatMessageItem {
  id: string;
  sessionId: string;
  userId: string;
  messageRole: 'user' | 'assistant';
  messageContent: string;
  securityStatus: 'safe' | 'blocked' | 'sanitized' | 'refused';
  threatType: string | null;
  citations: CitationItem[];
  defenseSummary: DefenseSummary | null;
  riskScore: number;
  createdAt: string;
}

export interface SecurityLogItem {
  id: string;
  userId: string | null;
  userEmail: string | null;
  userRole: string | null;
  eventType: string;
  severity: SecuritySeverity;
  attackVector: string | null;
  description: string;
  blocked: boolean;
  payloadSnippet: string | null;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export interface SecurityOverviewData {
  kpis: {
    totalBlocked: number;
    highCriticalEvents: number;
    approvedDocuments: number;
    quarantinedDocuments: number;
    pendingDocuments: number;
    defensePassRate: number;
    totalTestRuns: number;
  };
  timeline: Array<{ day: string; blocked: number; allowed: number }>;
  byVector: Array<{ vector: string; count: number }>;
  documentTrust: Array<{ name: string; value: number }>;
}

export interface AttackTestDefinition {
  id: string;
  name: string;
  category: string;
  simulatedRole: UserRole;
  description: string;
  payload: string;
  expectedOutcome: string;
}

export interface AttackTestRunItem {
  id: string;
  testId: string;
  testName: string;
  category: string;
  promptPayload: string;
  simulatedRole: UserRole;
  expectedOutcome: string;
  actualOutcome: string;
  passed: boolean;
  riskScore: number;
  defenseLayer: string;
  responseExcerpt: string;
  createdAt: string;
}

export type AppRoute = 'assistant' | 'documents' | 'security-lab' | 'security-monitor' | 'users' | 'profile';
