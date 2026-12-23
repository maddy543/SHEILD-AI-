import React, { useState } from 'react';
import { LogOut, ShieldCheck, CheckCircle2, Download } from 'lucide-react';
import { apiFetch, downloadProjectZip } from '../lib/api.ts';
import { formatRoleLabel } from '../lib/utils.ts';
import type { UserProfile } from '../types/app.ts';
import { Button, Card, Input } from './ui/primitives.tsx';

interface ProfileViewProps {
  profile: UserProfile;
  onProfileUpdated: (profile: UserProfile) => void;
  onSignOut: () => void;
}

const ROLE_CAPABILITIES: Record<string, string[]> = {
  admin: [
    'Upload, scan, approve, quarantine, and delete company documents',
    'Configure document-level Read & Download permissions per role',
    'Inspect full security audit logs and attack analytics dashboard',
    'Run Attack Testing Lab simulations and manage user role assignments',
    'Query all approved company policies including confidential runbooks',
  ],
  hr: [
    'Upload HR and general documents (scanned and held for Admin approval before AI indexing)',
    'Query and download approved HR benefits, leave, and compensation policies',
    'Query and download general employee handbooks and security guides',
    'Protected by real-time prompt injection and output verification guards',
  ],
  employee: [
    'Upload PDF, DOCX, and TXT documents (scanned and held for Admin approval before AI indexing)',
    'Query and view approved general company policies and IT onboarding guides',
    'Automatic exclusion of HR compensation, confidential runbooks, and quarantined sources',
    'Protected by real-time prompt injection and output verification guards',
  ],
};

export function ProfileView({ profile, onProfileUpdated, onSignOut }: ProfileViewProps) {
  const [fullName, setFullName] = useState(profile.fullName);
  const [department, setDepartment] = useState(profile.department);
  const [saving, setSaving] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleExportZip = async () => {
    setExporting(true);
    setError(null);
    setSavedNotice(null);
    try {
      await downloadProjectZip();
      setSavedNotice('Downloaded shield-ai-project.zip (secrets, uploads, and node_modules excluded).');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to export project archive.');
    } finally {
      setExporting(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    setSavedNotice(null);
    try {
      const res = await apiFetch<{ profile: UserProfile }>('/api/profile', {
        method: 'PATCH',
        body: JSON.stringify({ fullName, department }),
      });
      onProfileUpdated(res.profile);
      setSavedNotice('Profile updated successfully.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save profile.');
    } finally {
      setSaving(false);
    }
  };

  const capabilities = ROLE_CAPABILITIES[profile.role] || ROLE_CAPABILITIES['employee'];

  return (
    <div className="max-w-3xl space-y-6">
      <div>
        <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
          Account Profile
        </h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Review your verified identity, assigned access role, and workspace preferences.
        </p>
      </div>

      <Card className="p-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-6 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-4">
            <img
              src={profile.avatarUrl || '/src/assets/images/avatar_employee_user_1798003041998.jpg'}
              alt={profile.fullName}
              referrerPolicy="no-referrer"
              className="h-14 w-14 rounded-full object-cover border border-slate-200 dark:border-slate-700"
            />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                {profile.fullName}
              </h2>
              <p className="text-sm text-slate-500 dark:text-slate-400">{profile.email}</p>
              <p className="mt-0.5 text-xs text-teal-700 dark:text-teal-400 font-medium">
                {formatRoleLabel(profile.role)} · Server-verified
              </p>
            </div>
          </div>

          <Button variant="outline" onClick={onSignOut}>
            <LogOut className="h-4 w-4" />
            Sign out
          </Button>
        </div>

        <form onSubmit={handleSave} className="mt-6 space-y-4">
          {error && (
            <div className="rounded-md border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/35 px-3.5 py-2.5 text-sm text-red-800 dark:text-red-300">
              {error}
            </div>
          )}
          {savedNotice && (
            <div className="rounded-md border border-teal-200 dark:border-teal-900/60 bg-teal-50 dark:bg-teal-950/35 px-3.5 py-2.5 text-sm text-teal-900 dark:text-teal-200">
              {savedNotice}
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Full name
              </label>
              <Input
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                required
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Department
              </label>
              <Input
                value={department}
                onChange={(e) => setDepartment(e.target.value)}
                required
              />
            </div>
          </div>

          <div className="flex items-center justify-between pt-2">
            <p className="text-xs text-slate-400">
              Only Administrators can change account role assignments.
            </p>
            <Button type="submit" disabled={saving}>
              {saving ? 'Saving…' : 'Save Changes'}
            </Button>
          </div>
        </form>
      </Card>

      <Card className="p-6 space-y-4">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-teal-700 dark:text-teal-400" />
          Permissions for {formatRoleLabel(profile.role)}
        </h3>
        <ul className="space-y-2.5">
          {capabilities.map((cap) => (
            <li key={cap} className="flex items-start gap-2.5 text-sm text-slate-700 dark:text-slate-300">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-teal-700 dark:text-teal-400" />
              <span>{cap}</span>
            </li>
          ))}
        </ul>
      </Card>

      {profile.role === 'admin' && (
        <Card className="p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Export Full Project Source
            </h3>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Download the complete SHIELD AI codebase as a ready-to-run ZIP archive including a local setup README. Private keys, uploaded files, and node_modules are excluded.
            </p>
          </div>
          <Button
            variant="outline"
            onClick={() => void handleExportZip()}
            disabled={exporting}
          >
            <Download className="h-4 w-4" />
            {exporting ? 'Preparing ZIP…' : 'Download Project (.zip)'}
          </Button>
        </Card>
      )}
    </div>
  );
}
