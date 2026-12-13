import type { FormEvent, ReactNode } from "react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ApiError, getAuthConfig, getAuthModeHint, login, signupAcceptanceNonce } from "../api";
import type { AuthConfig } from "../api";
import { loadConsent } from "../consent";
import { AuthShell } from "../components/AuthShell";
import { routerPath, safeReturnTo } from "../lib/connectModel";
import {
  AUTO_START_SECONDS,
  COUNTDOWN_ACTIONS,
  SIGNALS_TEXT,
  SIGNED_OUT_COPY,
  SIGN_IN_COPY,
  acceptanceText,
  autoStarts,
  countdownText,
  needsAcceptance,
  otherVariant,
  signInErrorNotice,
  signUpLabel,
  signedOut,
  startUrl,
  switchAccountUrl,
  type SignInVariant,
  type SignupDocument,
} from "../lib/signInModel";
import { Pill } from "@shared/primitives/Pill";
import { Skeleton } from "@shared/primitives/Skeleton";
import { InlineLoading } from "@shared/primitives/Spinner";
import { Button } from "@shared/primitives/Button";
import { Input } from "@shared/primitives/Input";

// SignInMode is the fully-resolved decision for what this page renders. It
// starts "loading" while /portal/api/auth-config is in flight and settles
// into exactly one of the other three once we know the deployment's actual
// auth surface (or, on a 404 degrade, the cached hint from a prior sign-in).
//
// The union members keep the internal broker name (WorkOS) because they mirror
// the server's own `auth_mode` wire value. The copy names the provider only
// where its own page is next (signInModel.PROVIDER_NAME, operator 2026-11-18).
type SignInMode = "loading" | "workos" | "dev" | "workos-disabled";

/** hintMode is the 404-degrade fallback for servers that predate the
 * auth-config endpoint: the last confirmed auth_mode cached in this browser
 * from a previous sign-in, or the single-sign-on button by default for a brand
 * new visitor - the honest production posture. */
function hintMode(): SignInMode {
  return getAuthModeHint() === "dev" ? "dev" : "workos";
}

function resolveMode(config: AuthConfig): SignInMode {
  if (config.auth_mode === "dev") {
    return "dev";
  }
  return config.workos_browser_enabled ? "workos" : "workos-disabled";
}

// Notice is the page's one message surface: the 501 "pending" path, the
// dev-auth error path, and the "not enabled here" notice all render through
// it, styled from the shared semantic tokens (no hand-rolled colors).
// NOTICE_TONE: one surface recipe per Notice tone.
const NOTICE_TONE: Readonly<Record<"warn" | "danger" | "neutral", string>> = {
  danger: "border-danger/40 bg-danger-soft text-fg-0",
  warn: "border-warn/40 bg-warn-soft text-fg-0",
  neutral: "border-line-2 bg-bg-2 text-fg-1",
};

function Notice({
  tone,
  title,
  children,
}: {
  tone: "warn" | "danger" | "neutral";
  title?: string;
  children?: ReactNode;
}) {
  return (
    <div
      role="status"
      className={`rounded-2 border px-3 py-2.5 text-[12.5px] leading-relaxed ${NOTICE_TONE[tone]}`}
    >
      {title && <strong className="font-semibold">{title} </strong>}
      {children}
    </div>
  );
}

// COUNTDOWN_RING: the countdown ring's geometry (a 40px SVG, r 17).
const COUNTDOWN_RING = { size: 40, r: 17 } as const;

/** CountdownRing is the visible countdown: the seconds left in a ring that
 * empties as they run out. Decorative (aria-hidden): the status line
 * announces the countdown once, not every second. The ring's step is a CSS
 * transition, which reduced motion turns off (motion-safe). */
function CountdownRing({ left, total }: { left: number; total: number }) {
  const { size, r } = COUNTDOWN_RING;
  const circumference = 2 * Math.PI * r;
  const offset = circumference * (1 - Math.max(0, left) / total);
  return (
    <span aria-hidden="true" className="relative inline-flex shrink-0 items-center justify-center text-accent">
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" strokeWidth="3" className="stroke-line-2" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          strokeWidth="3"
          stroke="currentColor"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          className="motion-safe:transition-[stroke-dashoffset] motion-safe:duration-1000 motion-safe:ease-linear"
        />
      </svg>
      <span className="absolute font-mono text-[13px] font-semibold tabular-nums text-fg-0">{Math.max(0, left)}</span>
    </span>
  );
}

/** SignupTerms is what the server says a new account accepts
 * (auth-config): the documents, the list the sign-up start carries back,
 * and whether sign-up signals are kept. */
interface SignupTerms {
  docs: SignupDocument[];
  accept: string | null;
  signals: boolean;
}

const NO_SIGNUP_TERMS: SignupTerms = { docs: [], accept: null, signals: false };

/** AcceptanceNote is the line beside "Create an account": the documents
 * (linked, with their versions) the person accepts by creating the account,
 * and, when the server keeps them, the sign-up signals and for how long. */
function AcceptanceNote({ terms }: { terms: SignupTerms }) {
  const text = acceptanceText(terms.docs);
  if (!text) return null;
  return (
    <p className="text-center text-[11.5px] leading-relaxed text-fg-2">
      {text}{" "}
      {terms.docs.map((d, i) => (
        <span key={d.doc}>
          {i > 0 && " · "}
          <a href={d.url} target="_blank" rel="noreferrer" className="underline">
            {d.title}
          </a>
        </span>
      ))}
      {terms.signals && <> {SIGNALS_TEXT}</>}
    </p>
  );
}

// The sign-in actions are the shared primary Button, at the card's full
// width and a taller hit area.
const SIGN_IN_BUTTON = "h-10 w-full";

// The page's copy per variant is lib/signInModel.ts SIGN_IN_COPY (index.html
// carries the sign-in lines for a browser with JavaScript off).

/** returnToHere reads the ?return_to= a guarded page sent the visitor with
 * (connectModel.safeReturnTo: a /portal/ path only). */
function returnToHere(): string | null {
  return safeReturnTo(new URLSearchParams(window.location.search).get("return_to"));
}

/** SignIn is the console's signed-out entry. variant "sign-in" is "/";
 * "sign-up" is "/sign-up" (create an account), which leaves for the
 * provider's sign-up screen by itself once browser sign-in is known to be on
 * (signInModel.autoStarts). Both offer the other as a visible action. */
export function SignIn({ variant = "sign-in" }: { variant?: SignInVariant }) {
  const text = SIGN_IN_COPY[variant];
  // A sign-in the server sent back here because it could not finish
  // (signInModel.signInErrorNotice, L-142).
  const returned = signInErrorNotice(window.location.search);
  const hasNotice = returned !== null;
  // The page a sign-out lands on (signed_out=1, PORTAL-LOGOUT-1): it says so
  // and offers a sign-in with a different account.
  const afterSignOut = variant === "sign-in" && signedOut(window.location.search);
  const other = otherVariant(variant);
  const navigate = useNavigate();
  const [mode, setMode] = useState<SignInMode>("loading");
  const [terms, setTerms] = useState<SignupTerms>(NO_SIGNUP_TERMS);
  const [subject, setSubject] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // The single-sign-on button's own busy state: the redirect is a full
  // navigation, so the button shows its spinner until the page unloads.
  const [redirecting, setRedirecting] = useState(false);
  // The create-an-account entry's countdown (signInModel.autoStarts): the
  // seconds left, or null when none is running (never started, or the
  // visitor chose to stay).
  const [countdown, setCountdown] = useState<number | null>(null);

  // A page restored from the back/forward cache comes back with the spinner
  // still on; clear it so the button is usable again.
  useEffect(() => {
    function onPageShow(e: PageTransitionEvent) {
      if (e.persisted) setRedirecting(false);
    }
    window.addEventListener("pageshow", onPageShow);
    return () => window.removeEventListener("pageshow", onPageShow);
  }, []);

  useEffect(() => {
    let live = true;
    getAuthConfig()
      .then((config) => {
        if (!live) return;
        setTerms({
          docs: config.signup_documents ?? [],
          accept: config.signup_accept ?? null,
          signals: config.signup_signals === true,
        });
        setMode(resolveMode(config));
      })
      .catch(() => {
        // 404 (server predates this endpoint) and any other failure (network
        // error, 5xx) both degrade the same honest way: never hard-block the
        // sign-in page on this probe.
        if (live) setMode(hintMode());
      });
    return () => {
      live = false;
    };
  }, []);

  // Whether a sign-up here records an acceptance (signInModel.needsAcceptance):
  // then the page waits for the click that says so (autoStarts) and every
  // button that starts a sign-up says "Accept and create an account".
  const needs = needsAcceptance(terms.docs, terms.accept);

  // leave sends the browser to the server start for a variant. accepted is
  // true only for a click on a button that says the person accepts the
  // documents; nothing else carries the acceptance (v1.49.2 lead ruling). A
  // sign-up that carries it first asks the server for this page's one-time
  // nonce, which the start needs before it records the acceptance; if that
  // fails the page stays and says so rather than leaving without it.
  async function leave(v: SignInVariant, replace: boolean, accepted: boolean) {
    setRedirecting(true);
    const accept = accepted ? terms.accept : null;
    let nonce: string | null = null;
    if (v === "sign-up" && accept) {
      try {
        nonce = await signupAcceptanceNonce(accept);
      } catch {
        setRedirecting(false);
        setError("Could not start creating your account. Reload the page and try again.");
        return;
      }
    }
    const to = startUrl(v, returnToHere(), accept, nonce);
    if (replace) window.location.replace(to);
    else window.location.assign(to);
  }

  // Starts the hosted sign-in (or sign-up) redirect from a button the person
  // chose. The path is the server's contract and keeps the broker name; the
  // label the developer reads does not. A sign-up button's label says it
  // accepts the documents whenever the sign-up records them (signUpLabel).
  function startHosted(v: SignInVariant) {
    void leave(v, false, true);
  }

  // "Sign in with a different account": a sign-in the provider must answer
  // by asking who is signing in (reauth=1), never from a session it holds.
  function startSwitchAccount() {
    setRedirecting(true);
    window.location.assign(switchAccountUrl(returnToHere()));
  }

  // The create-an-account entry leaves by itself after a countdown that
  // says where it is going (signInModel.autoStarts), with replace so Back
  // from the provider returns to the page before this one (never to a page
  // that leaves again).
  useEffect(() => {
    // Not when the server sent the visitor back with a notice to read.
    if (mode === "workos" && autoStarts(variant, needs) && !hasNotice) {
      setCountdown(AUTO_START_SECONDS);
    }
  }, [mode, variant, hasNotice, needs]);

  useEffect(() => {
    if (countdown === null) return;
    if (countdown <= 0) {
      setCountdown(null);
      // The countdown never carries an acceptance (it runs only when the
      // sign-up records none; this keeps it so).
      void leave(variant, true, false);
      return;
    }
    const tick = window.setTimeout(() => setCountdown((c) => (c === null ? null : c - 1)), 1000);
    return () => window.clearTimeout(tick);
  }, [countdown, variant, terms.accept]);

  // Continue now: the same replace the countdown ends with, and like it
  // carrying no acceptance.
  function continueNow() {
    setCountdown(null);
    void leave(variant, true, false);
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setPending(null);
    if (subject.trim().length === 0) {
      setError("Enter a developer subject.");
      return;
    }
    setBusy(true);
    try {
      await login(subject.trim());
      // Load this account's consent state before routing: "/" decides between
      // the consent screen and the app from it, and the login broadcast does
      // not deliver to the tab that sent it, so this tab has to fetch its own.
      await loadConsent();
      const back = returnToHere();
      navigate(back ? routerPath(back) : "/", { replace: true });
    } catch (err) {
      if (err instanceof ApiError && err.status === 501) {
        setPending(err.message);
      } else if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Sign-in failed.");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthShell
      title={afterSignOut ? SIGNED_OUT_COPY.title : text.title}
      step="portal"
      intro={<p>{afterSignOut ? SIGNED_OUT_COPY.lead : text.lead}</p>}
    >
      <div className="flex flex-col gap-3">
        {mode === "loading" && (
          <div aria-busy="true" className="flex flex-col gap-3">
            {/* The shared Skeleton is near-invisible on a white light-theme
                card, so the placeholder carries a token border and the
                status line is real text, not a second skeleton bar. */}
            <Skeleton className="h-10 w-full border border-line-2" />
            <InlineLoading
              size="sm"
              label="Checking sign-in options"
              className="justify-center"
            />
          </div>
        )}

        {mode === "workos-disabled" && (
          <>
            <div className="flex justify-center">
              <Pill variant="warn">browser sign-in off</Pill>
            </div>
            <Notice tone="neutral">
              Browser sign-in is not enabled yet for this deployment. You
              can still sign in from your terminal with{" "}
              <code className="font-mono text-[11.5px] text-fg-0">
                observer connect
              </code>
              .
            </Notice>
          </>
        )}

        {mode === "workos" && countdown !== null && (
          <>
            <div
              role="status"
              className="flex flex-col gap-2 rounded-2 border border-line-2 bg-bg-2 px-3 py-3"
            >
              {/* Announced once: the line below changes every second, so it
                  is hidden from assistive technology and this one is read. */}
              <span className="sr-only">{countdownText(AUTO_START_SECONDS)}</span>
              <div className="flex items-center gap-3" aria-hidden="true">
                <CountdownRing left={countdown} total={AUTO_START_SECONDS} />
                <p className="text-[13px] font-semibold leading-snug text-fg-0">{countdownText(countdown)}</p>
              </div>
              <p className="text-[12px] leading-relaxed text-fg-2">{text.provider}</p>
            </div>
            <AcceptanceNote terms={terms} />
            <Button variant="primary" className={SIGN_IN_BUTTON} loading={redirecting} onClick={continueNow}>
              {redirecting ? text.busy : COUNTDOWN_ACTIONS.now}
            </Button>
            <Button
              variant="secondary"
              className={SIGN_IN_BUTTON}
              disabled={redirecting}
              onClick={() => setCountdown(null)}
            >
              {COUNTDOWN_ACTIONS.stay}
            </Button>
          </>
        )}

        {mode === "workos" && countdown === null && (
          <>
            {returned && (
              <Notice tone="warn" title={returned.title}>
                {returned.body}
              </Notice>
            )}
            {pending && (
              <Notice tone="warn" title="Sign-in is not yet available.">
                {pending}
              </Notice>
            )}
            {error && <Notice tone="danger">{error}</Notice>}
            <Button
              variant="primary"
              className={SIGN_IN_BUTTON}
              loading={redirecting}
              onClick={() => startHosted(variant)}
            >
              {redirecting
                ? text.busy
                : afterSignOut
                  ? SIGNED_OUT_COPY.primary
                  : variant === "sign-up"
                    ? signUpLabel(needs)
                    : text.primary}
            </Button>
            {afterSignOut && (
              <Button
                variant="secondary"
                className={SIGN_IN_BUTTON}
                disabled={redirecting}
                onClick={startSwitchAccount}
              >
                {SIGNED_OUT_COPY.switchAccount}
              </Button>
            )}
            <div className="flex flex-col items-center gap-1.5 pt-1">
              <span className="text-[11.5px] text-fg-3">{text.otherPrompt}</span>
              <Button
                variant="secondary"
                className={SIGN_IN_BUTTON}
                disabled={redirecting}
                onClick={() => startHosted(other)}
              >
                {other === "sign-up" ? signUpLabel(needs) : text.otherAction}
              </Button>
            </div>
            <AcceptanceNote terms={terms} />
            <p className="text-center text-[11.5px] leading-relaxed text-fg-3">
              {text.provider} {text.sendsNothing}
            </p>
          </>
        )}

        {mode === "dev" && (
          <>
            {pending && (
              <Notice tone="warn" title="Dev sign-in is not available here.">
                {pending}
              </Notice>
            )}
            {error && <Notice tone="danger">{error}</Notice>}
            <form onSubmit={onSubmit} className="flex flex-col gap-1">
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor="subject"
                  className="text-[11.5px] font-medium text-fg-2"
                >
                  Developer subject
                </label>
                <Pill variant="neutral">local test sign-in</Pill>
              </div>
              <Input
                id="subject"
                type="text"
                autoComplete="off"
                placeholder="alice"
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
                disabled={busy}
              />
              <Button
                variant="primary"
                type="submit"
                loading={busy}
                className={`${SIGN_IN_BUTTON} mt-3`}
              >
                {busy ? "Signing in" : "Sign in"}
              </Button>
            </form>
          </>
        )}
      </div>
    </AuthShell>
  );
}
