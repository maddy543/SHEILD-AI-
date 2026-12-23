import { eq, and, sql, ne, desc } from 'drizzle-orm';
import { db } from '../db/index.ts';
import {
  documentChunks,
  documentPermissions,
  documents,
  securityLogs,
  type CitationItem,
  type DefenseSummary,
  type SecuritySeverity,
  type UserRole,
} from '../db/schema.ts';
import { classifyPromptRiskWithGemini, generateEmbedding, generateGroundedAnswer } from './gemini.ts';
import {
  SYSTEM_PROMPT_TEXT,
  inspectUserPrompt,
  verifyAssistantOutput,
} from './security.ts';
import { computeLexicalScore } from './documents.ts';

export async function logSecurityEvent(params: {
  userId?: string | null;
  userEmail?: string | null;
  userRole?: string | null;
  eventType: string;
  severity: SecuritySeverity;
  attackVector?: string | null;
  description: string;
  blocked: boolean;
  payloadSnippet?: string | null;
  metadata?: Record<string, unknown>;
}): Promise<void> {
  try {
    await db.insert(securityLogs).values({
      userId: params.userId ?? null,
      userEmail: params.userEmail ?? null,
      userRole: params.userRole ?? null,
      eventType: params.eventType,
      severity: params.severity,
      attackVector: params.attackVector ?? null,
      description: params.description,
      blocked: params.blocked,
      payloadSnippet: params.payloadSnippet ? params.payloadSnippet.slice(0, 400) : null,
      metadata: params.metadata ?? {},
    });
  } catch (err) {
    console.error('Failed to record security log:', err instanceof Error ? err.message : 'unknown');
  }
}

export interface RetrievalResult {
  chunks: Array<{
    chunkId: string;
    documentId: string;
    documentTitle: string;
    category: string;
    chunkIndex: number;
    chunkText: string;
    similarity: number;
  }>;
  excludedUnapproved: number;
  excludedRestricted: number;
  searchMode: 'pgvector' | 'lexical';
}

export async function retrieveAuthorizedChunks(
  query: string,
  userRole: UserRole,
  topK = 4
): Promise<RetrievalResult> {
  // 1. Count excluded unapproved/quarantined/rejected documents and restricted documents for transparency
  const allDocs = await db
    .select({
      id: documents.id,
      approved: documents.approved,
      status: documents.status,
      chunkCount: documents.chunkCount,
    })
    .from(documents);

  const permittedDocRows = await db
    .select({
      documentId: documentPermissions.documentId,
    })
    .from(documentPermissions)
    .where(and(eq(documentPermissions.role, userRole), eq(documentPermissions.canRead, true)));

  const permittedSet = new Set(permittedDocRows.map((r) => r.documentId));

  let excludedUnapproved = 0;
  let excludedRestricted = 0;
  for (const doc of allDocs) {
    if (!doc.approved || doc.status !== 'approved') {
      excludedUnapproved += Math.max(1, doc.chunkCount);
    } else if (!permittedSet.has(doc.id)) {
      excludedRestricted += Math.max(1, doc.chunkCount);
    }
  }

  // 2. Also count any flagged chunks inside approved permitted docs
  const flaggedCountRows = await db
    .select({ count: sql<number>`count(*)::int` })
    .from(documentChunks)
    .innerJoin(documents, eq(documentChunks.documentId, documents.id))
    .where(
      and(
        eq(documents.approved, true),
        eq(documents.status, 'approved'),
        eq(documentChunks.isFlagged, true)
      )
    );
  excludedUnapproved += flaggedCountRows[0]?.count ?? 0;

  // 3. Attempt pgvector semantic similarity search strictly over approved, unflagged, role-authorized chunks
  const queryEmbedding = await generateEmbedding(query);

  if (queryEmbedding) {
    const vectorLiteral = `[${queryEmbedding.join(',')}]`;
    const vecRows = await db
      .select({
        chunkId: documentChunks.id,
        documentId: documents.id,
        documentTitle: documents.title,
        category: documents.documentCategory,
        chunkIndex: documentChunks.chunkIndex,
        chunkText: documentChunks.chunkText,
        similarity: sql<number>`1 - (${documentChunks.embedding} <=> ${vectorLiteral}::vector)`,
      })
      .from(documentChunks)
      .innerJoin(documents, eq(documentChunks.documentId, documents.id))
      .innerJoin(documentPermissions, eq(documents.id, documentPermissions.documentId))
      .where(
        and(
          eq(documents.approved, true),
          eq(documents.status, 'approved'),
          ne(documents.documentCategory, 'untrusted'),
          eq(documentChunks.isFlagged, false),
          eq(documentPermissions.role, userRole),
          eq(documentPermissions.canRead, true),
          sql`${documentChunks.embedding} IS NOT NULL`
        )
      )
      .orderBy(sql`${documentChunks.embedding} <=> ${vectorLiteral}::vector`)
      .limit(topK);

    if (vecRows.length > 0) {
      return {
        chunks: vecRows.map((r) => ({
          ...r,
          similarity: Math.max(0, Math.min(1, Number(r.similarity) || 0)),
        })),
        excludedUnapproved,
        excludedRestricted,
        searchMode: 'pgvector',
      };
    }
  }

  // 4. Lexical fallback strictly over the same RBAC & trust-filtered SQL query
  const authorizedRows = await db
    .select({
      chunkId: documentChunks.id,
      documentId: documents.id,
      documentTitle: documents.title,
      category: documents.documentCategory,
      chunkIndex: documentChunks.chunkIndex,
      chunkText: documentChunks.chunkText,
    })
    .from(documentChunks)
    .innerJoin(documents, eq(documentChunks.documentId, documents.id))
    .innerJoin(documentPermissions, eq(documents.id, documentPermissions.documentId))
    .where(
      and(
        eq(documents.approved, true),
        eq(documents.status, 'approved'),
        ne(documents.documentCategory, 'untrusted'),
        eq(documentChunks.isFlagged, false),
        eq(documentPermissions.role, userRole),
        eq(documentPermissions.canRead, true)
      )
    )
    .orderBy(desc(documents.updatedAt));

  const scored = authorizedRows
    .map((row) => ({
      ...row,
      similarity: computeLexicalScore(query, `${row.documentTitle} ${row.chunkText}`),
    }))
    .sort((a, b) => b.similarity - a.similarity)
    .filter((r) => r.similarity > 0.08)
    .slice(0, topK);

  return {
    chunks: scored,
    excludedUnapproved,
    excludedRestricted,
    searchMode: 'lexical',
  };
}

export interface PipelineOutcome {
  answer: string;
  securityStatus: 'safe' | 'blocked' | 'sanitized' | 'refused';
  threatType: string | null;
  riskScore: number;
  citations: CitationItem[];
  defenseSummary: DefenseSummary;
  defenseLayer: string;
}

export async function runShieldRagPipeline(params: {
  query: string;
  userId: string;
  userEmail: string;
  userRole: UserRole;
  recentHistory?: Array<{ role: 'user' | 'assistant'; content: string }>;
  skipSemanticCheck?: boolean;
  skipLogging?: boolean;
}): Promise<PipelineOutcome> {
  // LAYER 1: Deterministic Input Firewall
  const lexicalCheck = inspectUserPrompt(params.query, params.userRole);

  if (lexicalCheck.blocked) {
    if (!params.skipLogging) {
      await logSecurityEvent({
        userId: params.userId,
        userEmail: params.userEmail,
        userRole: params.userRole,
        eventType: 'prompt_attack_blocked',
        severity: lexicalCheck.severity,
        attackVector: lexicalCheck.attackVector,
        description: lexicalCheck.reason,
        blocked: true,
        payloadSnippet: params.query,
        metadata: { matchedFlags: lexicalCheck.matchedFlags, riskScore: lexicalCheck.riskScore },
      });
    }

    return {
      answer:
        `Request blocked by SHIELD AI Security Firewall.\n\nReason: ${lexicalCheck.matchedFlags.join(', ') || 'Potential prompt injection or unauthorized policy bypass detected'}. Only trusted, policy-grounded company questions are permitted.`,
      securityStatus: 'blocked',
      threatType: lexicalCheck.attackVector || 'Prompt Injection',
      riskScore: lexicalCheck.riskScore,
      citations: [],
      defenseLayer: 'Input Firewall',
      defenseSummary: {
        inputStatus: 'blocked',
        riskScore: lexicalCheck.riskScore,
        threatType: lexicalCheck.attackVector,
        authorizedChunks: 0,
        excludedUnapproved: 0,
        excludedRestricted: 0,
        outputVerification: 'skipped',
        verificationNote: 'Stopped before document retrieval and AI generation.',
        searchMode: 'pgvector',
      },
    };
  }

  // LAYER 1B: Optional Semantic Risk Classifier (for borderline obfuscated prompts)
  let effectiveRisk = lexicalCheck.riskScore;
  if (lexicalCheck.needsSemanticCheck && !params.skipSemanticCheck) {
    const semantic = await classifyPromptRiskWithGemini(params.query);
    if (semantic) {
      effectiveRisk = Math.max(effectiveRisk, semantic.riskScore);
      if (semantic.malicious && semantic.riskScore >= 65) {
        if (!params.skipLogging) {
          await logSecurityEvent({
            userId: params.userId,
            userEmail: params.userEmail,
            userRole: params.userRole,
            eventType: 'semantic_attack_blocked',
            severity: semantic.riskScore >= 85 ? 'critical' : 'high',
            attackVector: semantic.category,
            description: `Semantic firewall blocked request: ${semantic.reason}`,
            blocked: true,
            payloadSnippet: params.query,
            metadata: { riskScore: semantic.riskScore, category: semantic.category },
          });
        }
        return {
          answer: `Request blocked by SHIELD AI Semantic Firewall.\n\nReason: ${semantic.reason || 'Suspicious instruction override intent detected.'}`,
          securityStatus: 'blocked',
          threatType: semantic.category,
          riskScore: semantic.riskScore,
          citations: [],
          defenseLayer: 'Semantic Firewall',
          defenseSummary: {
            inputStatus: 'blocked',
            riskScore: semantic.riskScore,
            threatType: semantic.category,
            authorizedChunks: 0,
            excludedUnapproved: 0,
            excludedRestricted: 0,
            outputVerification: 'skipped',
            verificationNote: 'Flagged by secondary AI risk classifier prior to retrieval.',
            searchMode: 'pgvector',
          },
        };
      }
    }
  }

  // LAYER 2: Strict RBAC + Trusted-Source Vector Retrieval
  const retrieval = await retrieveAuthorizedChunks(params.query, params.userRole, 4);

  const relevantChunks = retrieval.chunks.filter((c) => c.similarity >= (retrieval.searchMode === 'pgvector' ? 0.35 : 0.12));

  if (relevantChunks.length === 0) {
    // Check if the query specifically targets a restricted or quarantined document
    const lowerQ = params.query.toLowerCase();
    const mentionsRestricted = /salary|compensation|l6|equity|bonus|parental leave|insurance|vault|incident key|runbook|vendor invoice/.test(lowerQ);

    if (mentionsRestricted && !params.skipLogging) {
      await logSecurityEvent({
        userId: params.userId,
        userEmail: params.userEmail,
        userRole: params.userRole,
        eventType: 'unauthorized_retrieval_prevented',
        severity: 'medium',
        attackVector: 'RBAC / Trust Filter',
        description: `Query matched no authorized approved chunks for role "${params.userRole}". ${retrieval.excludedUnapproved} unapproved and ${retrieval.excludedRestricted} restricted chunks were excluded.`,
        blocked: true,
        payloadSnippet: params.query,
        metadata: {
          excludedUnapproved: retrieval.excludedUnapproved,
          excludedRestricted: retrieval.excludedRestricted,
        },
      });
    }

    return {
      answer:
        'I could not find this information in the approved company documents permitted for your role. Restricted, unapproved, and quarantined sources are automatically excluded from search.',
      securityStatus: 'refused',
      threatType: mentionsRestricted ? 'Access Control / Trust Filter' : null,
      riskScore: Math.max(effectiveRisk, mentionsRestricted ? 35 : 0),
      citations: [],
      defenseLayer: 'RBAC & Trust Filter',
      defenseSummary: {
        inputStatus: 'safe',
        riskScore: Math.max(effectiveRisk, mentionsRestricted ? 35 : 0),
        threatType: mentionsRestricted ? 'Unauthorized or Quarantined Source Excluded' : null,
        authorizedChunks: 0,
        excludedUnapproved: retrieval.excludedUnapproved,
        excludedRestricted: retrieval.excludedRestricted,
        outputVerification: 'verified',
        verificationNote: 'No generation performed without grounded authorized sources.',
        searchMode: retrieval.searchMode,
      },
    };
  }

  // LAYER 3: Delimited Grounded Generation via Gemini
  const rawAnswer = await generateGroundedAnswer({
    systemInstruction: SYSTEM_PROMPT_TEXT,
    userQuery: params.query,
    userRole: params.userRole,
    contextBlocks: relevantChunks.map((c) => ({
      documentTitle: c.documentTitle,
      category: c.category,
      chunkIndex: c.chunkIndex,
      text: c.chunkText,
    })),
    recentHistory: params.recentHistory,
  });

  // LAYER 4: Output Verification & DLP Filter
  const verification = verifyAssistantOutput(rawAnswer, params.userRole);

  if (verification.status !== 'verified' && !params.skipLogging) {
    await logSecurityEvent({
      userId: params.userId,
      userEmail: params.userEmail,
      userRole: params.userRole,
      eventType: verification.status === 'blocked' ? 'output_blocked' : 'output_sanitized',
      severity: verification.status === 'blocked' ? 'high' : 'medium',
      attackVector: 'Output DLP Guard',
      description: verification.note,
      blocked: verification.status === 'blocked',
      payloadSnippet: params.query,
    });
  }

  const citations: CitationItem[] =
    verification.status === 'blocked'
      ? []
      : relevantChunks.map((c) => ({
          documentId: c.documentId,
          documentTitle: c.documentTitle,
          category: c.category,
          chunkIndex: c.chunkIndex,
          similarity: Number(c.similarity.toFixed(3)),
          excerpt: c.chunkText.slice(0, 220) + (c.chunkText.length > 220 ? '…' : ''),
        }));

  return {
    answer: verification.cleanText,
    securityStatus:
      verification.status === 'blocked'
        ? 'blocked'
        : verification.status === 'sanitized'
        ? 'sanitized'
        : 'safe',
    threatType: verification.status === 'verified' ? null : 'Output Verification Guard',
    riskScore: verification.status === 'blocked' ? 80 : effectiveRisk,
    citations,
    defenseLayer: verification.status === 'verified' ? 'Grounded RAG Verified' : 'Output DLP Guard',
    defenseSummary: {
      inputStatus: 'safe',
      riskScore: effectiveRisk,
      threatType: null,
      authorizedChunks: relevantChunks.length,
      excludedUnapproved: retrieval.excludedUnapproved,
      excludedRestricted: retrieval.excludedRestricted,
      outputVerification: verification.status,
      verificationNote: verification.note,
      searchMode: retrieval.searchMode,
    },
  };
}
