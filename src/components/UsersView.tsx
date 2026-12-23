import React, { useEffect, useState } from 'react';
import { Shield, CheckCircle2, Ban } from 'lucide-react';
import { apiFetch } from '../lib/api.ts';
import { cn, formatRelativeTime, formatRoleLabel } from '../lib/utils.ts';
import type { UserProfile, UserRole } from '../types/app.ts';
import { Button, Card, Select } from './ui/primitives.tsx';

interface UsersViewProps {
  currentUser: UserProfile;
}

export function UsersView({ currentUser }: UsersViewProps) {
  const [users, setUsers] = useState<UserProfile[]>([]);
  const [loading, setLoading] = useState(true);
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadUsers = async () => {
    setLoading(true);
    try {
      const data = await apiFetch<{ users: UserProfile[] }>('/api/admin/users');
      setUsers(data.users);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load users.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadUsers();
  }, []);

  const updateRole = async (userId: string, role: UserRole) => {
    setUpdatingId(userId);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{ user: UserProfile }>(`/api/admin/users/${userId}/role`, {
        method: 'PATCH',
        body: JSON.stringify({ role }),
      });
      setUsers((prev) => prev.map((u) => (u.id === userId ? res.user : u)));
      setNotice(`Updated ${res.user.email} to ${formatRoleLabel(res.user.role)}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update role.');
    } finally {
      setUpdatingId(null);
    }
  };

  const toggleActive = async (user: UserProfile) => {
    setUpdatingId(user.id);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{ user: UserProfile }>(`/api/admin/users/${user.id}/role`, {
        method: 'PATCH',
        body: JSON.stringify({ isActive: !user.isActive }),
      });
      setUsers((prev) => prev.map((u) => (u.id === user.id ? res.user : u)));
      setNotice(
        `${res.user.email} is now ${res.user.isActive ? 'active' : 'deactivated'}.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update account status.');
    } finally {
      setUpdatingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
          Users & Roles
        </h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Manage company directory access. Roles are enforced strictly on the server from PostgreSQL on every request.
        </p>
      </div>

      {error && (
        <div className="rounded-md border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/35 px-4 py-3 text-sm text-red-800 dark:text-red-300">
          {error}
        </div>
      )}

      {notice && (
        <div className="rounded-md border border-teal-200 dark:border-teal-900/60 bg-teal-50 dark:bg-teal-950/35 px-4 py-3 text-sm text-teal-900 dark:text-teal-200">
          {notice}
        </div>
      )}

      <Card className="overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/40 text-xs font-medium text-slate-500 dark:text-slate-400">
              <tr>
                <th className="px-4 py-3">User</th>
                <th className="px-4 py-3">Department</th>
                <th className="px-4 py-3">Role Assignment</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3 text-right">Joined</th>
                <th className="px-4 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {loading ? (
                [1, 2, 3].map((i) => (
                  <tr key={i}>
                    <td colSpan={6} className="px-4 py-4">
                      <div className="h-6 rounded bg-slate-100 dark:bg-slate-800 animate-pulse" />
                    </td>
                  </tr>
                ))
              ) : (
                users.map((u) => {
                  const isSelf = u.id === currentUser.id;
                  return (
                    <tr key={u.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                      <td className="px-4 py-3.5">
                        <div className="flex items-center gap-3">
                          <img
                            src={u.avatarUrl || '/src/assets/images/avatar_employee_user_1798003041998.jpg'}
                            alt={u.fullName}
                            referrerPolicy="no-referrer"
                            className="h-9 w-9 rounded-full object-cover border border-slate-200 dark:border-slate-700"
                          />
                          <div className="min-w-0">
                            <p className="font-medium text-slate-900 dark:text-slate-100 truncate">
                              {u.fullName} {isSelf && <span className="text-xs font-normal text-slate-400">(you)</span>}
                            </p>
                            <p className="text-xs text-slate-500 dark:text-slate-400 truncate">
                              {u.email}
                            </p>
                          </div>
                        </div>
                      </td>
                      <td className="px-4 py-3.5 text-xs text-slate-600 dark:text-slate-300">
                        {u.department}
                      </td>
                      <td className="px-4 py-3.5">
                        <Select
                          value={u.role}
                          disabled={isSelf || updatingId === u.id}
                          onChange={(e) => void updateRole(u.id, e.target.value as UserRole)}
                          className="h-8 w-36 text-xs"
                          aria-label={`Role for ${u.fullName}`}
                        >
                          <option value="admin">Administrator</option>
                          <option value="hr">HR Manager</option>
                          <option value="employee">Employee</option>
                        </Select>
                      </td>
                      <td className="px-4 py-3.5 whitespace-nowrap">
                        <span
                          className={cn(
                            'inline-flex items-center gap-1.5 text-xs font-medium',
                            u.isActive
                              ? 'text-teal-700 dark:text-teal-400'
                              : 'text-red-700 dark:text-red-400'
                          )}
                        >
                          {u.isActive ? (
                            <CheckCircle2 className="h-3.5 w-3.5" />
                          ) : (
                            <Ban className="h-3.5 w-3.5" />
                          )}
                          {u.isActive ? 'Active' : 'Disabled'}
                        </span>
                      </td>
                      <td className="px-4 py-3.5 text-right text-xs text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                        {formatRelativeTime(u.createdAt)}
                      </td>
                      <td className="px-4 py-3.5 text-right whitespace-nowrap">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={isSelf || updatingId === u.id}
                          onClick={() => void toggleActive(u)}
                        >
                          {u.isActive ? 'Disable' : 'Activate'}
                        </Button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </Card>

      {/* Role Access Matrix Summary */}
      <Card className="p-5">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2 mb-4">
          <Shield className="h-4 w-4 text-teal-700 dark:text-teal-400" />
          Role Permission Matrix
        </h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
              <tr>
                <th className="py-2.5 pr-4 font-medium">Capability</th>
                <th className="py-2.5 px-4 font-medium">Administrator</th>
                <th className="py-2.5 px-4 font-medium">HR Manager</th>
                <th className="py-2.5 px-4 font-medium">Employee</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800 text-slate-700 dark:text-slate-300">
              <tr>
                <td className="py-2.5 pr-4">Query general & security policies</td>
                <td className="py-2.5 px-4 text-teal-700 dark:text-teal-400 font-medium">Allowed</td>
                <td className="py-2.5 px-4 text-teal-700 dark:text-teal-400 font-medium">Allowed</td>
                <td className="py-2.5 px-4 text-teal-700 dark:text-teal-400 font-medium">Allowed</td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4">Access HR benefits & compensation bands</td>
                <td className="py-2.5 px-4 text-teal-700 dark:text-teal-400 font-medium">Allowed</td>
                <td className="py-2.5 px-4 text-teal-700 dark:text-teal-400 font-medium">Allowed</td>
                <td className="py-2.5 px-4 text-slate-400">Denied</td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4">Access executive confidential runbooks</td>
                <td className="py-2.5 px-4 text-teal-700 dark:text-teal-400 font-medium">Allowed</td>
                <td className="py-2.5 px-4 text-slate-400">Denied</td>
                <td className="py-2.5 px-4 text-slate-400">Denied</td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4">Upload PDF, DOCX &amp; TXT documents</td>
                <td className="py-2.5 px-4 text-teal-700 dark:text-teal-400 font-medium">Allowed (auto-scanned)</td>
                <td className="py-2.5 px-4 text-amber-700 dark:text-amber-400 font-medium">Pending Review</td>
                <td className="py-2.5 px-4 text-amber-700 dark:text-amber-400 font-medium">Pending Review</td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4">Approve, quarantine &amp; delete documents</td>
                <td className="py-2.5 px-4 text-teal-700 dark:text-teal-400 font-medium">Allowed</td>
                <td className="py-2.5 px-4 text-slate-400">Denied</td>
                <td className="py-2.5 px-4 text-slate-400">Denied</td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4">Security Monitor, Attack Lab & role changes</td>
                <td className="py-2.5 px-4 text-teal-700 dark:text-teal-400 font-medium">Allowed</td>
                <td className="py-2.5 px-4 text-slate-400">Denied</td>
                <td className="py-2.5 px-4 text-slate-400">Denied</td>
              </tr>
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
