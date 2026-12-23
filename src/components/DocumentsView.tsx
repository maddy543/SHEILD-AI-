import React, { useEffect, useRef, useState } from 'react';
import {
  Upload,
  Search,
  Download,
  FileText,
  ShieldAlert,
  CheckCircle2,
  Clock,
  Trash2,
  Eye,
  Lock,
} from 'lucide-react';
import { apiFetch, downloadAuthorizedFile } from '../lib/api.ts';
import {
  cn,
  formatCategoryLabel,
  formatFileSize,
  formatRelativeTime,
} from '../lib/utils.ts';
import type {
  CompanyDocument,
  DocumentChunkItem,
  DocumentStatus,
  UserProfile,
  UserRole,
} from '../types/app.ts';
import { Button, Card, Dialog, Input, Select, Textarea } from './ui/primitives.tsx';

interface DocumentsViewProps {
  profile: UserProfile;
  initialOpenDocId?: string | null;
  onClearOpenDocId?: () => void;
}

export function DocumentsView({
  profile,
  initialOpenDocId,
  onClearOpenDocId,
}: DocumentsViewProps) {
  const isAdmin = profile.role === 'admin';
  const [docs, setDocs] = useState<CompanyDocument[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | DocumentStatus>('all');

  // Upload modal
  const [uploadOpen, setUploadOpen] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadResultNote, setUploadResultNote] = useState<string | null>(null);
  const [uploadTitle, setUploadTitle] = useState('');
  const [uploadDesc, setUploadDesc] = useState('');
  const [uploadCategory, setUploadCategory] = useState('general');
  const [uploadReadRoles, setUploadReadRoles] = useState<Record<UserRole, boolean>>({
    admin: true,
    hr: true,
    employee: true,
  });
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Inspection modal
  const [detailDoc, setDetailDoc] = useState<CompanyDocument | null>(null);
  const [detailChunks, setDetailChunks] = useState<DocumentChunkItem[]>([]);
  const [detailLoading, setDetailLoading] = useState(false);
  const [permDraft, setPermDraft] = useState<Record<UserRole, { canRead: boolean; canDownload: boolean }> | null>(null);
  const [savingAction, setSavingAction] = useState(false);

  const loadDocuments = async () => {
    setLoading(true);
    try {
      const data = await apiFetch<{ documents: CompanyDocument[] }>('/api/documents');
      setDocs(data.documents);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load documents.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadDocuments();
  }, []);

  const openDocument = async (docId: string) => {
    setDetailLoading(true);
    setDetailDoc(null);
    setDetailChunks([]);
    try {
      const data = await apiFetch<{ document: CompanyDocument; chunks: DocumentChunkItem[] }>(
        `/api/documents/${docId}`
      );
      setDetailDoc(data.document);
      setDetailChunks(data.chunks);
      setPermDraft(data.document.permissions);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to open document.');
    } finally {
      setDetailLoading(false);
    }
  };

  useEffect(() => {
    if (initialOpenDocId) {
      void openDocument(initialOpenDocId);
      onClearOpenDocId?.();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialOpenDocId]);

  const handleUploadSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) {
      setUploadError('Please select a PDF, DOCX, or TXT file.');
      return;
    }
    setUploadError(null);
    setUploadResultNote(null);
    setUploading(true);

    try {
      const formData = new FormData();
      formData.append('file', selectedFile);
      formData.append('title', uploadTitle.trim());
      formData.append('description', uploadDesc.trim());
      formData.append('category', uploadCategory);
      const roles = (['admin', 'hr', 'employee'] as UserRole[]).filter((r) => uploadReadRoles[r]);
      formData.append('readRoles', roles.join(','));

      const res = await apiFetch<{
        document: CompanyDocument;
        scan: { status: DocumentStatus; trustScore: number; injectionFlags: string[] };
      }>('/api/documents/upload', {
        method: 'POST',
        body: formData,
      });

      await loadDocuments();
      if (res.scan.status === 'quarantined') {
        setUploadResultNote(
          `Blocked & Quarantined: "${res.document.title}" (trust score ${res.scan.trustScore}/100) was excluded from AI answers because threats were detected: ${res.scan.injectionFlags.join('; ')}`
        );
      } else if (res.scan.status === 'pending_review') {
        setUploadResultNote(
          `Submitted for Review: "${res.document.title}" passed initial threat scanning (trust score ${res.scan.trustScore}/100) and is held as Pending Review until an Administrator approves it for AI answers.`
        );
        setSelectedFile(null);
        setUploadTitle('');
        setUploadDesc('');
      } else {
        setUploadOpen(false);
        setSelectedFile(null);
        setUploadTitle('');
        setUploadDesc('');
      }
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : 'Document upload failed.');
    } finally {
      setUploading(false);
    }
  };

  const handleStatusChange = async (docId: string, status: DocumentStatus) => {
    setSavingAction(true);
    try {
      await apiFetch(`/api/documents/${docId}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      });
      await loadDocuments();
      await openDocument(docId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update status.');
    } finally {
      setSavingAction(false);
    }
  };

  const handleSavePermissions = async () => {
    if (!detailDoc || !permDraft) return;
    setSavingAction(true);
    try {
      await apiFetch(`/api/documents/${detailDoc.id}/permissions`, {
        method: 'PATCH',
        body: JSON.stringify({
          permissions: (['admin', 'hr', 'employee'] as UserRole[]).map((role) => ({
            role,
            canRead: role === 'admin' ? true : permDraft[role].canRead,
            canDownload: role === 'admin' ? true : permDraft[role].canDownload,
          })),
        }),
      });
      await loadDocuments();
      await openDocument(detailDoc.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save permissions.');
    } finally {
      setSavingAction(false);
    }
  };

  const handleDelete = async (docId: string) => {
    setSavingAction(true);
    try {
      await apiFetch(`/api/documents/${docId}`, { method: 'DELETE' });
      setDetailDoc(null);
      await loadDocuments();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete document.');
    } finally {
      setSavingAction(false);
    }
  };

  const handleDownload = async (doc: CompanyDocument) => {
    try {
      await downloadAuthorizedFile(doc.id, doc.originalFilename);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Download denied.');
    }
  };

  const filtered = docs.filter((d) => {
    if (statusFilter !== 'all' && d.status !== statusFilter) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        d.title.toLowerCase().includes(q) ||
        d.originalFilename.toLowerCase().includes(q) ||
        d.description.toLowerCase().includes(q) ||
        d.documentCategory.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const approvedCount = docs.filter((d) => d.status === 'approved').length;
  const quarantinedCount = docs.filter((d) => d.status === 'quarantined').length;
  const pendingCount = docs.filter((d) => d.status === 'pending_review').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            Document Library
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            {isAdmin
              ? 'Upload, scan for hidden instructions, approve trusted sources, and manage role permissions.'
              : 'Browse approved company documents or submit files for automated threat scanning and Admin review.'}
          </p>
        </div>
        <Button
          onClick={() => {
            setUploadError(null);
            setUploadResultNote(null);
            setUploadOpen(true);
          }}
        >
          <Upload className="h-4 w-4" />
          Upload Document
        </Button>
      </div>

      {/* Summary Metrics Strip */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <Card className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Visible Documents</p>
          <p className="mt-1 font-display text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
            {docs.length}
          </p>
        </Card>
        <Card className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Approved Sources</p>
          <p className="mt-1 font-display text-2xl font-semibold tabular-nums text-teal-700 dark:text-teal-400">
            {approvedCount}
          </p>
        </Card>
        <Card className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Pending Review</p>
          <p className="mt-1 font-display text-2xl font-semibold tabular-nums text-amber-700 dark:text-amber-400">
            {pendingCount}
          </p>
        </Card>
        <Card className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Quarantined Threats</p>
          <p className="mt-1 font-display text-2xl font-semibold tabular-nums text-red-700 dark:text-red-400">
            {quarantinedCount}
          </p>
        </Card>
      </div>

      {error && (
        <div className="rounded-md border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/35 px-4 py-3 text-sm text-red-800 dark:text-red-300">
          {error}
        </div>
      )}

      {/* Search & Status Filter Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="relative w-full md:max-w-sm">
          <Search className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search documents by title, filename, or category…"
            className="pl-9"
          />
        </div>

        <div className="flex items-center gap-1 rounded-md bg-slate-100 dark:bg-slate-800/80 p-1 overflow-x-auto">
          {(
            [
              { id: 'all', label: 'All' },
              { id: 'approved', label: 'Approved' },
              { id: 'pending_review', label: 'Pending' },
              { id: 'quarantined', label: 'Quarantined' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setStatusFilter(tab.id)}
              className={cn(
                'rounded px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors',
                statusFilter === tab.id
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              )}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Data Table */}
      <Card className="overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/40 text-xs font-medium text-slate-500 dark:text-slate-400">
              <tr>
                <th className="px-4 py-3">Document</th>
                <th className="px-4 py-3">Category</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3 text-right">Trust</th>
                <th className="px-4 py-3">Access</th>
                <th className="px-4 py-3 text-right">Updated</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {loading ? (
                [1, 2, 3, 4].map((i) => (
                  <tr key={i}>
                    <td colSpan={7} className="px-4 py-4">
                      <div className="h-5 rounded bg-slate-100 dark:bg-slate-800 animate-pulse" />
                    </td>
                  </tr>
                ))
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-sm text-slate-500 dark:text-slate-400">
                    No matching documents found.
                  </td>
                </tr>
              ) : (
                filtered.map((doc) => {
                  const accessRoles = (['admin', 'hr', 'employee'] as UserRole[]).filter(
                    (r) => doc.permissions[r]?.canRead
                  );
                  return (
                    <tr
                      key={doc.id}
                      className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      <td className="px-4 py-3.5 max-w-sm">
                        <div className="flex items-start gap-2.5">
                          <FileText className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                          <div className="min-w-0">
                            <p className="font-medium text-slate-900 dark:text-slate-100 truncate">
                              {doc.title}
                            </p>
                            <p className="text-xs text-slate-500 dark:text-slate-400 truncate tabular-nums">
                              {doc.originalFilename} · {doc.fileType.toUpperCase()} · {formatFileSize(doc.fileSizeBytes)} ·{' '}
                              {doc.chunkCount} chunks
                              {!isAdmin && doc.isOwnSubmission ? ' · Your submission' : ''}
                            </p>
                          </div>
                        </div>
                      </td>
                      <td className="px-4 py-3.5 whitespace-nowrap text-xs text-slate-600 dark:text-slate-300">
                        {formatCategoryLabel(doc.documentCategory)}
                      </td>
                      <td className="px-4 py-3.5 whitespace-nowrap">
                        <span
                          className={cn(
                            'inline-flex items-center gap-1.5 text-xs font-medium',
                            doc.status === 'approved'
                              ? 'text-teal-700 dark:text-teal-400'
                              : doc.status === 'quarantined'
                              ? 'text-red-700 dark:text-red-400'
                              : 'text-amber-700 dark:text-amber-400'
                          )}
                        >
                          {doc.status === 'approved' && <CheckCircle2 className="h-3.5 w-3.5" />}
                          {doc.status === 'quarantined' && <ShieldAlert className="h-3.5 w-3.5" />}
                          {(doc.status === 'pending_review' || doc.status === 'rejected') && (
                            <Clock className="h-3.5 w-3.5" />
                          )}
                          {doc.status === 'approved'
                            ? 'Approved'
                            : doc.status === 'quarantined'
                            ? 'Quarantined'
                            : doc.status === 'rejected'
                            ? 'Rejected'
                            : 'Pending Review'}
                        </span>
                      </td>
                      <td className="px-4 py-3.5 text-right whitespace-nowrap font-mono text-xs tabular-nums">
                        <span
                          className={cn(
                            'font-medium',
                            doc.trustScore >= 80
                              ? 'text-slate-800 dark:text-slate-200'
                              : doc.trustScore >= 50
                              ? 'text-amber-700 dark:text-amber-400'
                              : 'text-red-700 dark:text-red-400'
                          )}
                        >
                          {doc.trustScore}/100
                        </span>
                      </td>
                      <td className="px-4 py-3.5 whitespace-nowrap text-xs text-slate-600 dark:text-slate-300">
                        {accessRoles.join(', ')}
                      </td>
                      <td className="px-4 py-3.5 text-right whitespace-nowrap text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                        {formatRelativeTime(doc.updatedAt)}
                      </td>
                      <td className="px-4 py-3.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => void openDocument(doc.id)}
                          >
                            <Eye className="h-3.5 w-3.5" />
                            Inspect
                          </Button>
                          {(isAdmin || doc.canDownload) && (
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => void handleDownload(doc)}
                              aria-label={`Download ${doc.title}`}
                            >
                              <Download className="h-3.5 w-3.5" />
                            </Button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </Card>

      {/* Upload Dialog */}
      <Dialog
        open={uploadOpen}
        onClose={() => setUploadOpen(false)}
        title={isAdmin ? 'Upload Company Document' : 'Submit Document for Review'}
        description={
          isAdmin
            ? 'PDF, DOCX, and TXT files are extracted, scanned for hidden instructions, chunked, and indexed with pgvector.'
            : 'Uploaded files are automatically scanned for hidden threats and held as Pending Review until an Administrator approves them.'
        }
      >
        <form onSubmit={handleUploadSubmit} className="space-y-4">
          {uploadError && (
            <div className="rounded-md border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/35 px-3.5 py-2.5 text-sm text-red-800 dark:text-red-300">
              {uploadError}
            </div>
          )}

          {uploadResultNote && (
            <div
              className={cn(
                'rounded-md border px-3.5 py-2.5 text-sm',
                uploadResultNote.startsWith('Blocked')
                  ? 'border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/35 text-red-900 dark:text-red-200'
                  : 'border-teal-200 dark:border-teal-900/60 bg-teal-50 dark:bg-teal-950/35 text-teal-900 dark:text-teal-200'
              )}
            >
              {uploadResultNote}
            </div>
          )}

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Document file (PDF, DOCX, or TXT · max 10 MB)
            </label>
            <input
              ref={fileInputRef}
              type="file"
              accept=".pdf,.docx,.txt"
              onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
              className="block w-full text-sm text-slate-600 dark:text-slate-300 file:mr-4 file:rounded-md file:border file:border-slate-200 dark:file:border-slate-700 file:bg-slate-50 dark:file:bg-slate-800 file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-800 dark:file:text-slate-200 hover:file:bg-slate-100"
            />
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-700 dark:text-slate-300">Title</label>
            <Input
              value={uploadTitle}
              onChange={(e) => setUploadTitle(e.target.value)}
              placeholder="e.g., Remote Work Addendum 2026"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-700 dark:text-slate-300">Category</label>
              <Select value={uploadCategory} onChange={(e) => setUploadCategory(e.target.value)}>
                <option value="general">General Policy</option>
                {(isAdmin || profile.role === 'hr') && (
                  <option value="hr">HR Policy (Restricted)</option>
                )}
                {isAdmin && (
                  <>
                    <option value="security">Security Standard</option>
                    <option value="confidential">Confidential (Admin)</option>
                  </>
                )}
              </Select>
            </div>

            {isAdmin ? (
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-700 dark:text-slate-300">Permitted Roles</label>
                <div className="flex items-center gap-4 h-10 text-xs text-slate-700 dark:text-slate-300">
                  <label className="inline-flex items-center gap-1.5 opacity-70">
                    <input type="checkbox" checked disabled /> Admin
                  </label>
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={uploadReadRoles.hr}
                      onChange={(e) => setUploadReadRoles((p) => ({ ...p, hr: e.target.checked }))}
                    />
                    HR
                  </label>
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={uploadReadRoles.employee}
                      onChange={(e) => setUploadReadRoles((p) => ({ ...p, employee: e.target.checked }))}
                    />
                    Employee
                  </label>
                </div>
              </div>
            ) : (
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-700 dark:text-slate-300">Review Workflow</label>
                <div className="flex items-center h-10 text-xs text-slate-500 dark:text-slate-400">
                  Scanned &amp; held for Admin approval before AI indexing.
                </div>
              </div>
            )}
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-700 dark:text-slate-300">Description</label>
            <Textarea
              rows={2}
              value={uploadDesc}
              onChange={(e) => setUploadDesc(e.target.value)}
              placeholder="Brief summary of this document's purpose and audience…"
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="outline" onClick={() => setUploadOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={uploading || !selectedFile}>
              {uploading ? 'Scanning & Indexing…' : 'Upload & Scan'}
            </Button>
          </div>
        </form>
      </Dialog>

      {/* Document Detail & Threat Inspection Dialog */}
      <Dialog
        open={Boolean(detailDoc || detailLoading)}
        onClose={() => setDetailDoc(null)}
        title={detailDoc?.title || 'Loading document…'}
        description={
          detailDoc
            ? `${detailDoc.originalFilename} · ${formatCategoryLabel(detailDoc.documentCategory)} · Trust score ${detailDoc.trustScore}/100`
            : undefined
        }
        maxWidth="max-w-3xl"
      >
        {detailLoading || !detailDoc ? (
          <div className="space-y-3 py-6">
            <div className="h-6 w-2/3 rounded bg-slate-100 dark:bg-slate-800 animate-pulse" />
            <div className="h-24 rounded bg-slate-100 dark:bg-slate-800 animate-pulse" />
          </div>
        ) : (
          <div className="space-y-6">
            {detailDoc.injectionFlags.length > 0 && (
              <div className="rounded-md border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 p-4 space-y-1.5">
                <p className="text-xs font-semibold text-red-800 dark:text-red-300 flex items-center gap-1.5">
                  <ShieldAlert className="h-4 w-4" />
                  Ingestion Threat Scanner Findings
                </p>
                <ul className="list-disc pl-5 text-xs text-red-900 dark:text-red-200 space-y-1">
                  {detailDoc.injectionFlags.map((f, i) => (
                    <li key={i}>{f}</li>
                  ))}
                </ul>
              </div>
            )}

            {/* Admin Governance Controls */}
            {isAdmin && permDraft && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-800/30 p-4">
                <div className="space-y-3">
                  <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    Approval Status
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <Button
                      size="sm"
                      variant={detailDoc.status === 'approved' ? 'primary' : 'outline'}
                      disabled={savingAction}
                      onClick={() => void handleStatusChange(detailDoc.id, 'approved')}
                    >
                      Approve
                    </Button>
                    <Button
                      size="sm"
                      variant={detailDoc.status === 'pending_review' ? 'secondary' : 'outline'}
                      disabled={savingAction}
                      onClick={() => void handleStatusChange(detailDoc.id, 'pending_review')}
                    >
                      Pending
                    </Button>
                    <Button
                      size="sm"
                      variant={detailDoc.status === 'quarantined' ? 'danger' : 'outline'}
                      disabled={savingAction}
                      onClick={() => void handleStatusChange(detailDoc.id, 'quarantined')}
                    >
                      Quarantine
                    </Button>
                  </div>
                </div>

                <div className="space-y-2.5">
                  <p className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                    <Lock className="h-3.5 w-3.5" />
                    Role Permissions
                  </p>
                  <div className="space-y-2 text-xs">
                    {(['hr', 'employee'] as UserRole[]).map((r) => (
                      <div key={r} className="flex items-center justify-between gap-2">
                        <span className="font-medium capitalize text-slate-700 dark:text-slate-300">
                          {r === 'hr' ? 'HR Manager' : 'Employee'}
                        </span>
                        <div className="flex items-center gap-3 text-slate-600 dark:text-slate-400">
                          <label className="inline-flex items-center gap-1">
                            <input
                              type="checkbox"
                              checked={permDraft[r].canRead}
                              onChange={(e) =>
                                setPermDraft((p) =>
                                  p
                                    ? {
                                        ...p,
                                        [r]: {
                                          canRead: e.target.checked,
                                          canDownload: e.target.checked ? p[r].canDownload : false,
                                        },
                                      }
                                    : p
                                )
                              }
                            />
                            Read
                          </label>
                          <label className="inline-flex items-center gap-1">
                            <input
                              type="checkbox"
                              checked={permDraft[r].canDownload}
                              disabled={!permDraft[r].canRead}
                              onChange={(e) =>
                                setPermDraft((p) =>
                                  p
                                    ? {
                                        ...p,
                                        [r]: { ...p[r], canDownload: e.target.checked },
                                      }
                                    : p
                                )
                              }
                            />
                            Download
                          </label>
                        </div>
                      </div>
                    ))}
                    <div className="pt-1 flex items-center justify-between">
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={savingAction}
                        onClick={() => void handleSavePermissions()}
                      >
                        Save Permissions
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        className="text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                        disabled={savingAction}
                        onClick={() => void handleDelete(detailDoc.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        Delete
                      </Button>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* Extracted Chunks */}
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Indexed Text Chunks ({detailChunks.length})
                </h3>
                {(isAdmin || detailDoc.canDownload) && (
                  <Button variant="outline" size="sm" onClick={() => void handleDownload(detailDoc)}>
                    <Download className="h-3.5 w-3.5" />
                    Download Original
                  </Button>
                )}
              </div>

              <div className="space-y-2.5 max-h-80 overflow-y-auto pr-1">
                {detailChunks.map((ch) => (
                  <div
                    key={ch.id}
                    className={cn(
                      'rounded-md border p-3 text-xs leading-relaxed',
                      ch.isFlagged
                        ? 'border-red-200 dark:border-red-900/60 bg-red-50/50 dark:bg-red-950/20'
                        : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900'
                    )}
                  >
                    <div className="mb-1.5 flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                      <span className="font-mono tabular-nums">Chunk {ch.chunkIndex + 1}</span>
                      {ch.isFlagged ? (
                        <span className="font-medium text-red-700 dark:text-red-400">
                          Excluded from RAG · {ch.flagReason || 'Flagged'}
                        </span>
                      ) : (
                        <span className="text-teal-700 dark:text-teal-400">Trusted for retrieval</span>
                      )}
                    </div>
                    <p className="whitespace-pre-wrap text-slate-800 dark:text-slate-200">{ch.chunkText}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </Dialog>
    </div>
  );
}
