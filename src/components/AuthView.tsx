import React, { useState } from 'react';
import { ShieldCheck, ArrowRight, Eye, EyeOff, KeyRound, Moon, Sun } from 'lucide-react';
import { signInWithGoogle } from '../lib/firebase.ts';
import { apiFetch, setMemorySessionToken } from '../lib/api.ts';
import type { UserProfile } from '../types/app.ts';
import { Button, Input } from './ui/primitives.tsx';

type AuthMode = 'login' | 'register' | 'forgot' | 'reset';

interface AuthViewProps {
  onAuthenticated: (profile: UserProfile) => void;
  darkMode: boolean;
  onToggleTheme: () => void;
}

export function AuthView({ onAuthenticated, darkMode, onToggleTheme }: AuthViewProps) {
  const [mode, setMode] = useState<AuthMode>('login');
  const [fullName, setFullName] = useState('');
  const [department, setDepartment] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  const handleGoogleSignIn = async () => {
    setError(null);
    setInfo(null);
    setLoading(true);
    try {
      setMemorySessionToken(null);
      await signInWithGoogle();
      const data = await apiFetch<{ profile: UserProfile }>('/api/auth/me');
      onAuthenticated(data.profile);
    } catch (err) {
      const code =
        err && typeof err === 'object' && 'code' in err && typeof err.code === 'string'
          ? err.code
          : '';
      if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
        setInfo(
          'Google sign-in popup was closed before completing. Please try again and keep the popup open—or sign in with Email & Password below.'
        );
      } else if (code === 'auth/popup-blocked') {
        setError(
          'Your browser blocked the Google sign-in popup. Allow popups for this site or sign in with Email & Password below.'
        );
      } else if (code === 'auth/unauthorized-domain') {
        setError(
          'This domain is not authorized for Google Sign-In yet. Add it in Firebase Console → Authentication → Settings → Authorized domains, or use Email & Password below.'
        );
      } else {
        setError(err instanceof Error ? err.message : 'Google sign-in failed. Please try Email & Password below.');
      }
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setLoading(true);

    try {
      if (mode === 'login') {
        const res = await apiFetch<{ token: string; profile: UserProfile }>('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({ email, password }),
        });
        setMemorySessionToken(res.token);
        onAuthenticated(res.profile);
      } else if (mode === 'register') {
        const res = await apiFetch<{ token: string; profile: UserProfile }>('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({
            fullName,
            email,
            password,
            department: department.trim() || undefined,
          }),
        });
        setMemorySessionToken(res.token);
        onAuthenticated(res.profile);
      } else if (mode === 'forgot') {
        const res = await apiFetch<{ message: string; demoResetToken?: string }>(
          '/api/auth/forgot-password',
          {
            method: 'POST',
            body: JSON.stringify({ email }),
          }
        );
        if (res.demoResetToken) {
          setResetToken(res.demoResetToken);
          setInfo(
            'A one-time reset token has been generated for this demo environment. Enter your new password below.'
          );
          setMode('reset');
        } else {
          setInfo(res.message);
        }
      } else if (mode === 'reset') {
        const res = await apiFetch<{ message: string }>('/api/auth/reset-password', {
          method: 'POST',
          body: JSON.stringify({ token: resetToken, newPassword }),
        });
        setInfo(res.message);
        setPassword('');
        setNewPassword('');
        setMode('login');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication request failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen grid grid-cols-1 lg:grid-cols-12 bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100">
      {/* Left Visual Column */}
      <div className="relative hidden lg:flex lg:col-span-6 xl:col-span-7 overflow-hidden bg-slate-900">
        <img
          src="/src/assets/images/shield_auth_hero_1798003039734.jpg"
          alt="Layered smoked glass and slate vault panels representing enterprise AI defense"
          referrerPolicy="no-referrer"
          className="absolute inset-0 h-full w-full object-cover"
        />
        <div className="absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/45 to-slate-950/35" />

        <div className="relative z-10 flex flex-col justify-between p-12 text-white w-full">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-6 w-6 text-teal-400" strokeWidth={2} />
            <span className="font-display text-lg font-semibold tracking-tight">SHIELD AI</span>
          </div>

          <div className="max-w-lg space-y-5">
            <h1 className="font-display text-4xl xl:text-5xl font-semibold tracking-tight leading-[1.12] text-white">
              Trust Company Data. Block AI Attacks.
            </h1>
            <p className="text-base text-slate-200 leading-relaxed">
              Secure knowledge assistant backed by role-based PostgreSQL access control,
              vector retrieval over verified company records, and real-time prompt injection defense.
            </p>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-2 pt-3 border-t border-white/15 text-xs text-slate-300">
              <span>Role-Based Retrieval</span>
              <span aria-hidden="true">·</span>
              <span>Poisoned PDF Quarantine</span>
              <span aria-hidden="true">·</span>
              <span>Output Verification</span>
              <span aria-hidden="true">·</span>
              <span>Attack Simulation Lab</span>
            </div>
          </div>

          <div className="text-xs text-slate-400">
            Meridian Corp Knowledge Governance Workspace
          </div>
        </div>
      </div>

      {/* Right Auth Form Column */}
      <div className="lg:col-span-6 xl:col-span-5 flex flex-col justify-between px-6 py-8 sm:px-12 lg:px-14">
        <div className="flex items-center justify-between">
          <div className="flex lg:hidden items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-teal-700 dark:text-teal-400" />
            <span className="font-display text-base font-semibold tracking-tight">SHIELD AI</span>
          </div>
          <div className="hidden lg:block" />
          <button
            type="button"
            onClick={onToggleTheme}
            aria-label="Toggle color theme"
            className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white transition-colors"
          >
            {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
        </div>

        <div className="mx-auto w-full max-w-md py-10">
          <div className="mb-8 space-y-1.5">
            <h2 className="font-display text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
              {mode === 'login' && 'Sign in to SHIELD AI'}
              {mode === 'register' && 'Create an account'}
              {mode === 'forgot' && 'Reset your password'}
              {mode === 'reset' && 'Set a new password'}
            </h2>
            <p className="text-sm text-slate-500 dark:text-slate-400">
              {mode === 'login' && 'Access authorized company knowledge with verified identity.'}
              {mode === 'register' && 'New accounts start with Employee access until updated by an Administrator.'}
              {mode === 'forgot' && 'Enter your email address to generate a one-time reset token.'}
              {mode === 'reset' && 'Confirm your reset token and choose a new password.'}
            </p>
          </div>

          {(mode === 'login' || mode === 'register') && (
            <>
              <Button
                type="button"
                variant="outline"
                size="lg"
                className="w-full"
                onClick={handleGoogleSignIn}
                disabled={loading}
              >
                <svg className="h-4 w-4" viewBox="0 0 24 24" aria-hidden="true">
                  <path
                    d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92a5.06 5.06 0 0 1-2.2 3.32v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.1z"
                    fill="#4285F4"
                  />
                  <path
                    d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"
                    fill="#34A853"
                  />
                  <path
                    d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z"
                    fill="#FBBC05"
                  />
                  <path
                    d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"
                    fill="#EA4335"
                  />
                </svg>
                Continue with Google
              </Button>

              <div className="my-6 flex items-center gap-3 text-xs text-slate-400">
                <div className="h-px flex-1 bg-slate-200 dark:bg-slate-800" />
                <span>or with email</span>
                <div className="h-px flex-1 bg-slate-200 dark:bg-slate-800" />
              </div>
            </>
          )}

          {error && (
            <div className="mb-4 rounded-md border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/40 px-3.5 py-2.5 text-sm text-red-800 dark:text-red-300">
              {error}
            </div>
          )}

          {info && (
            <div className="mb-4 rounded-md border border-teal-200 dark:border-teal-900/60 bg-teal-50 dark:bg-teal-950/40 px-3.5 py-2.5 text-sm text-teal-900 dark:text-teal-200">
              {info}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-700 dark:text-slate-300" htmlFor="auth-fullname">
                    Full name
                  </label>
                  <Input
                    id="auth-fullname"
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Rivera"
                    autoComplete="name"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-700 dark:text-slate-300" htmlFor="auth-dept">
                    Department
                  </label>
                  <Input
                    id="auth-dept"
                    type="text"
                    value={department}
                    onChange={(e) => setDepartment(e.target.value)}
                    placeholder="Product Engineering"
                  />
                </div>
              </>
            )}

            {(mode === 'login' || mode === 'register' || mode === 'forgot') && (
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-700 dark:text-slate-300" htmlFor="auth-email">
                  Work email
                </label>
                <Input
                  id="auth-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="name@company.com"
                  autoComplete="email"
                />
              </div>
            )}

            {(mode === 'login' || mode === 'register') && (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium text-slate-700 dark:text-slate-300" htmlFor="auth-password">
                    Password
                  </label>
                  {mode === 'login' && (
                    <button
                      type="button"
                      onClick={() => {
                        setError(null);
                        setInfo(null);
                        setMode('forgot');
                      }}
                      className="text-xs text-teal-700 dark:text-teal-400 hover:underline"
                    >
                      Forgot password?
                    </button>
                  )}
                </div>
                <div className="relative">
                  <Input
                    id="auth-password"
                    type={showPassword ? 'text' : 'password'}
                    required
                    minLength={mode === 'register' ? 8 : 1}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={mode === 'register' ? 'At least 8 characters' : 'Enter password'}
                    autoComplete={mode === 'register' ? 'new-password' : 'current-password'}
                    className="pr-10"
                  />
                  <button
                    type="button"
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    onClick={() => setShowPassword((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
            )}

            {mode === 'reset' && (
              <>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-700 dark:text-slate-300" htmlFor="reset-token">
                    Reset token
                  </label>
                  <Input
                    id="reset-token"
                    type="text"
                    required
                    value={resetToken}
                    onChange={(e) => setResetToken(e.target.value)}
                    placeholder="Paste one-time reset token"
                    className="font-mono text-xs"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-700 dark:text-slate-300" htmlFor="reset-new-password">
                    New password
                  </label>
                  <Input
                    id="reset-new-password"
                    type="password"
                    required
                    minLength={8}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="At least 8 characters"
                    autoComplete="new-password"
                  />
                </div>
              </>
            )}

            <Button type="submit" size="lg" className="w-full" disabled={loading}>
              {loading ? (
                'Verifying...'
              ) : mode === 'login' ? (
                <>
                  Sign in
                  <ArrowRight className="h-4 w-4" />
                </>
              ) : mode === 'register' ? (
                'Create account'
              ) : mode === 'forgot' ? (
                <>
                  <KeyRound className="h-4 w-4" />
                  Request reset token
                </>
              ) : (
                'Update password'
              )}
            </Button>
          </form>

          <div className="mt-6 text-center text-sm text-slate-500 dark:text-slate-400">
            {mode === 'login' && (
              <>
                Need an account?{' '}
                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    setInfo(null);
                    setMode('register');
                  }}
                  className="font-medium text-teal-700 dark:text-teal-400 hover:underline"
                >
                  Register
                </button>
              </>
            )}
            {(mode === 'register' || mode === 'forgot' || mode === 'reset') && (
              <>
                Already have credentials?{' '}
                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    setInfo(null);
                    setMode('login');
                  }}
                  className="font-medium text-teal-700 dark:text-teal-400 hover:underline"
                >
                  Back to sign in
                </button>
              </>
            )}
          </div>
        </div>

        <div className="flex items-center justify-between text-xs text-slate-400 border-t border-slate-200 dark:border-slate-800 pt-4">
          <span>Server-verified role enforcement</span>
          <span>PostgreSQL + pgvector</span>
        </div>
      </div>
    </div>
  );
}
