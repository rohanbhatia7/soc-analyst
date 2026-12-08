import { useState, type FormEvent } from "react";
import { api, type Session } from "./api";

const MAX_EMAIL_LENGTH = 254;
const MIN_REGISTRATION_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_LENGTH = 128;

type Props = {
  error: string;
  onClearError: () => void;
  onError: (error: unknown) => void;
  onAuthenticated: (session: Session) => void;
};

/** Handle sign-in and account creation, then pass the active session to the app. */
export function AuthForm({
  error,
  onClearError,
  onError,
  onAuthenticated,
}: Props) {
  const [creatingAccount, setCreatingAccount] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);

  async function submitAuth(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    onClearError();
    try {
      const r = await api<Session>(
        creatingAccount ? "/auth/register" : "/auth/login",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, password }),
        },
      );
      onAuthenticated(r);
    } catch (e) {
      onError(e);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="login">
      <div className="login-card">
        <div className="brand">
          <span className="logo">S</span>SOC ANALYST
        </div>
        <h1>{creatingAccount ? "Create account" : "Sign in"}</h1>
        <form onSubmit={submitAuth}>
          <label>
            Email
            <input
              type="email"
              autoComplete="username"
              maxLength={MAX_EMAIL_LENGTH}
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
          </label>
          <label>
            Password
            <input
              type="password"
              autoComplete={
                creatingAccount ? "new-password" : "current-password"
              }
              minLength={
                creatingAccount ? MIN_REGISTRATION_PASSWORD_LENGTH : undefined
              }
              maxLength={MAX_PASSWORD_LENGTH}
              aria-describedby={creatingAccount ? "password-help" : undefined}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </label>
          {creatingAccount && (
            <p id="password-help" className="muted small password-help">
              Use at least {MIN_REGISTRATION_PASSWORD_LENGTH} characters.
            </p>
          )}
          <button disabled={busy}>
            {creatingAccount
              ? busy
                ? "Creating account…"
                : "Create account"
              : busy
                ? "Signing in…"
                : "Sign in"}
          </button>
        </form>
        {error && (
          <p role="alert" className="error">
            {error}
          </p>
        )}
        <button
          className="secondary"
          type="button"
          disabled={busy}
          onClick={() => {
            setCreatingAccount((current) => !current);
            setPassword("");
            onClearError();
          }}
        >
          {creatingAccount ? "Back to sign in" : "Create an account"}
        </button>
      </div>
    </main>
  );
}
