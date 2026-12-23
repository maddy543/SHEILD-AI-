import React, { useEffect, useState } from 'react';
import { onAuthStateChanged } from 'firebase/auth';
import {
  ShieldCheck,
  MessageSquare,
  FileText,
  FlaskConical,
  Activity,
  Users,
  UserCircle2,
  Moon,
  Sun,
  LogOut,
  Menu,
  X,
} from 'lucide-react';
import { auth, firebaseSignOut } from './lib/firebase.ts';
import { apiFetch, getMemorySessionToken, setMemorySessionToken } from './lib/api.ts';
import { cn, formatRoleLabel } from './lib/utils.ts';
import type { AppRoute, UserProfile } from './types/app.ts';
import { AuthView } from './components/AuthView.tsx';
import { AssistantView } from './components/AssistantView.tsx';
import { DocumentsView } from './components/DocumentsView.tsx';
import { SecurityLabView } from './components/SecurityLabView.tsx';
import { SecurityMonitorView } from './components/SecurityMonitorView.tsx';
import { UsersView } from './components/UsersView.tsx';
import { ProfileView } from './components/ProfileView.tsx';

interface NavItem {
  id: AppRoute;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  adminOnly?: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'assistant', label: 'Assistant', icon: MessageSquare },
  { id: 'documents', label: 'Documents', icon: FileText },
  { id: 'security-lab', label: 'Attack Lab', icon: FlaskConical, adminOnly: true },
  { id: 'security-monitor', label: 'Security Monitor', icon: Activity, adminOnly: true },
  { id: 'users', label: 'Users & Roles', icon: Users, adminOnly: true },
  { id: 'profile', label: 'Profile', icon: UserCircle2 },
];

export default function App() {
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [booting, setBooting] = useState(true);
  const [route, setRoute] = useState<AppRoute>('assistant');
  const [openDocId, setOpenDocId] = useState<string | null>(null);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    return localStorage.getItem('shield-theme') === 'dark';
  });

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
      localStorage.setItem('shield-theme', 'dark');
    } else {
      root.classList.remove('dark');
      localStorage.setItem('shield-theme', 'light');
    }
  }, [darkMode]);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, async (fbUser) => {
      if (fbUser) {
        try {
          setMemorySessionToken(null);
          const data = await apiFetch<{ profile: UserProfile }>('/api/auth/me');
          setProfile(data.profile);
        } catch {
          setProfile(null);
        } finally {
          setBooting(false);
        }
      } else if (!getMemorySessionToken()) {
        setProfile(null);
        setBooting(false);
      } else {
        setBooting(false);
      }
    });
    return () => unsub();
  }, []);

  const handleAuthenticated = (nextProfile: UserProfile) => {
    setProfile(nextProfile);
    setRoute('assistant');
  };

  const handleSignOut = async () => {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // ignore sign out cleanup error
    }
    setMemorySessionToken(null);
    try {
      await firebaseSignOut();
    } catch {
      // ignore if password auth
    }
    setProfile(null);
    setRoute('assistant');
  };

  if (booting) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-[#0B1120] text-slate-600 dark:text-slate-300">
        <div className="flex items-center gap-3 text-sm">
          <ShieldCheck className="h-5 w-5 text-teal-700 dark:text-teal-400" />
          <span>Loading SHIELD AI workspace…</span>
        </div>
      </div>
    );
  }

  if (!profile) {
    return (
      <AuthView
        onAuthenticated={handleAuthenticated}
        darkMode={darkMode}
        onToggleTheme={() => setDarkMode((d) => !d)}
      />
    );
  }

  const visibleNav = NAV_ITEMS.filter((item) => (!item.adminOnly ? true : profile.role === 'admin'));
  const activeRouteItem = visibleNav.find((i) => i.id === route) || visibleNav[0];
  const currentRoute = activeRouteItem.id;

  const navigate = (next: AppRoute) => {
    setRoute(next);
    setMobileNavOpen(false);
  };

  const handleOpenDocFromChat = (docId: string) => {
    setOpenDocId(docId);
    setRoute('documents');
  };

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden md:flex md:w-64 shrink-0 flex-col border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="flex h-16 items-center gap-2.5 border-b border-slate-200 dark:border-slate-800 px-5">
          <ShieldCheck className="h-5 w-5 text-teal-700 dark:text-teal-400 shrink-0" />
          <span className="font-display text-base font-semibold tracking-tight whitespace-nowrap">
            SHIELD AI
          </span>
        </div>

        <nav className="flex-1 space-y-1 p-3" aria-label="Primary navigation">
          {visibleNav.map((item) => {
            const Icon = item.icon;
            const active = currentRoute === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigate(item.id)}
                className={cn(
                  'w-full flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors whitespace-nowrap',
                  active
                    ? 'bg-slate-100 dark:bg-slate-800 text-teal-800 dark:text-teal-300'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-white'
                )}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-200 dark:border-slate-800 p-4 space-y-3">
          <div className="flex items-center gap-3 min-w-0">
            <img
              src={profile.avatarUrl || '/src/assets/images/avatar_employee_user_1798003041998.jpg'}
              alt={profile.fullName}
              referrerPolicy="no-referrer"
              className="h-9 w-9 rounded-full object-cover border border-slate-200 dark:border-slate-700 shrink-0"
            />
            <div className="min-w-0 flex-1">
              <p className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
                {profile.fullName}
              </p>
              <p className="truncate text-[11px] text-slate-500 dark:text-slate-400">
                {formatRoleLabel(profile.role)}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => void handleSignOut()}
            className="w-full flex items-center justify-center gap-2 rounded-md border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-white transition-colors"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign out
          </button>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-50 md:hidden bg-slate-950/60"
          onClick={() => setMobileNavOpen(false)}
        >
          <aside
            className="w-72 max-w-[85vw] h-full bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 flex flex-col"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex h-16 items-center justify-between border-b border-slate-200 dark:border-slate-800 px-5">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-teal-700 dark:text-teal-400" />
                <span className="font-display text-base font-semibold">SHIELD AI</span>
              </div>
              <button
                type="button"
                aria-label="Close navigation"
                onClick={() => setMobileNavOpen(false)}
                className="p-1.5 text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="flex-1 space-y-1 p-3">
              {visibleNav.map((item) => {
                const Icon = item.icon;
                const active = currentRoute === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => navigate(item.id)}
                    className={cn(
                      'w-full flex items-center gap-3 rounded-md px-3 py-2.5 text-sm font-medium transition-colors',
                      active
                        ? 'bg-slate-100 dark:bg-slate-800 text-teal-800 dark:text-teal-300'
                        : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/60'
                    )}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
            <div className="border-t border-slate-200 dark:border-slate-800 p-4">
              <button
                type="button"
                onClick={() => void handleSignOut()}
                className="w-full flex items-center justify-center gap-2 rounded-md border border-slate-200 dark:border-slate-700 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                <LogOut className="h-3.5 w-3.5" />
                Sign out
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 backdrop-blur px-4 sm:px-6">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="md:hidden rounded-md p-2 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm truncate">
              <span className="text-slate-500 dark:text-slate-400 hidden sm:inline">SHIELD AI</span>
              <span className="text-slate-300 dark:text-slate-700 hidden sm:inline" aria-hidden="true">
                /
              </span>
              <span className="font-medium text-slate-900 dark:text-white truncate">
                {activeRouteItem.label}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <span className="hidden sm:inline text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
              {formatRoleLabel(profile.role)}
            </span>
            <button
              type="button"
              onClick={() => setDarkMode((d) => !d)}
              aria-label="Toggle color theme"
              className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white transition-colors"
            >
              {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {currentRoute === 'assistant' && (
            <AssistantView profile={profile} onOpenDocument={handleOpenDocFromChat} />
          )}
          {currentRoute === 'documents' && (
            <DocumentsView
              profile={profile}
              initialOpenDocId={openDocId}
              onClearOpenDocId={() => setOpenDocId(null)}
            />
          )}
          {currentRoute === 'security-lab' && profile.role === 'admin' && <SecurityLabView />}
          {currentRoute === 'security-monitor' && profile.role === 'admin' && (
            <SecurityMonitorView darkMode={darkMode} />
          )}
          {currentRoute === 'users' && profile.role === 'admin' && (
            <UsersView currentUser={profile} />
          )}
          {currentRoute === 'profile' && (
            <ProfileView
              profile={profile}
              onProfileUpdated={(updated) => setProfile(updated)}
              onSignOut={() => void handleSignOut()}
            />
          )}
        </main>
      </div>
    </div>
  );
}
