/**
 * Shared config shape across the v0.2 middleware + route handlers.
 *
 * The defaults are the public Authio cookie-name convention. Customers
 * who run multiple BFFs under the same parent domain (e.g. the Authio
 * dashboard alongside a customer app) should rename them to avoid
 * collisions — the dashboard uses `authio_dashboard_session` /
 * `authio_dashboard_refresh` for that reason.
 */
export interface AuthioCookieConfig {
  /**
   * Authio API base URL. Defaults to the production auth-api host
   * (`https://auth-api.authio.com`). For self-hosted deployments,
   * point this at your auth-core ingress.
   */
  apiUrl?: string;
  /** Cookie name for the access JWT. Defaults to "authio_session". */
  sessionCookieName?: string;
  /** Cookie name for the refresh token. Defaults to "authio_refresh". */
  refreshCookieName?: string;
  /**
   * Access-cookie TTL in seconds. Matches auth-core's access-JWT TTL
   * (15 minutes) by default; you almost never want to change this.
   * The cookie ages out roughly when the JWT does — silent renewal
   * via the middleware takes over from there.
   */
  accessCookieMaxAge?: number;
  /**
   * Refresh-cookie TTL in seconds. Defaults to 30 days. Auth-core
   * enforces the per-org `refresh_window_min` on every refresh
   * exchange, so a longer local cookie just decays into
   * "auth-core says no" on the next refresh — you don't need to
   * mirror org policy here.
   */
  refreshCookieMaxAge?: number;
  /**
   * Cookie name for the login-CSRF nonce that the sign-in handler
   * writes and the callback handler reads. Defaults to
   * `authio_callback_state`. Multi-BFF deployments under the same
   * parent domain should rename this alongside the session/refresh
   * cookies to avoid collisions.
   */
  callbackStateCookieName?: string;
  /**
   * TTL for the callback-state cookie in seconds. Defaults to 1 hour.
   * It must outlast the whole sign-in: time spent on the hosted page
   * plus the emailed code or link, which alone is valid for 10 minutes.
   * If it expires first, a correct sign-in is refused with
   * `csrf_state_mismatch`. The cookie is a random, HttpOnly, single-use
   * value, so a longer lifetime does not make it easier to forge.
   */
  callbackStateCookieMaxAge?: number;
  /**
   * Cookie name for the PKCE code_verifier written during an OAuth
   * authorize sign-in and read by the callback handler on `?code=`
   * exchange. Defaults to `authio_pkce_verifier`.
   */
  pkceVerifierCookieName?: string;
  /**
   * Cookie name for the DCR client_id written during OAuth authorize
   * sign-in. Defaults to `authio_oauth_client_id`.
   */
  oauthClientIdCookieName?: string;
  /**
   * Opt in to DPoP-bound refresh tokens (RFC 9449). The callback
   * handler generates a per-session P-256 keypair, binds its
   * thumbprint to the session at the handoff exchange, and every
   * refresh presents a fresh proof signed by the same key — a
   * refresh token leaked without the key is useless. Requires
   * `dpopSealSecret` (or `AUTHIO_DPOP_SEAL_SECRET`). Default false.
   */
  dpop?: boolean;
  /**
   * Secret used to encrypt the per-session DPoP private key inside
   * its HttpOnly cookie (compact JWE, dir + A256GCM). Use a long
   * random string, the same across all instances of the deployment.
   * Falls back to the `AUTHIO_DPOP_SEAL_SECRET` env var.
   */
  dpopSealSecret?: string;
  /**
   * Cookie name for the sealed DPoP private key. Defaults to
   * `authio_dpop_key`. Multi-BFF deployments under the same parent
   * domain should rename it alongside the session/refresh cookies.
   */
  dpopCookieName?: string;
}

export interface ResolvedAuthioCookieConfig {
  apiUrl: string;
  sessionCookieName: string;
  refreshCookieName: string;
  accessCookieMaxAge: number;
  refreshCookieMaxAge: number;
  callbackStateCookieName: string;
  callbackStateCookieMaxAge: number;
  pkceVerifierCookieName: string;
  oauthClientIdCookieName: string;
  dpop: boolean;
  dpopSealSecret: string;
  dpopCookieName: string;
}

export const DEFAULT_API_URL = "https://auth-api.authio.com";
export const DEFAULT_SESSION_COOKIE = "authio_session";
export const DEFAULT_REFRESH_COOKIE = "authio_refresh";
export const DEFAULT_ACCESS_COOKIE_MAX_AGE = 15 * 60;
export const DEFAULT_REFRESH_COOKIE_MAX_AGE = 30 * 24 * 60 * 60;
export const DEFAULT_CALLBACK_STATE_COOKIE = "authio_callback_state";
export const DEFAULT_CALLBACK_STATE_COOKIE_MAX_AGE = 60 * 60;
export const DEFAULT_PKCE_VERIFIER_COOKIE = "authio_pkce_verifier";
export const DEFAULT_OAUTH_CLIENT_ID_COOKIE = "authio_oauth_client_id";
export const DEFAULT_DPOP_COOKIE = "authio_dpop_key";

function envDPoPSealSecret(): string {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const p = (globalThis as any).process as
    | { env?: Record<string, string | undefined> }
    | undefined;
  return p?.env?.AUTHIO_DPOP_SEAL_SECRET ?? "";
}

export function resolveCookieConfig(
  opts: AuthioCookieConfig = {},
): ResolvedAuthioCookieConfig {
  return {
    apiUrl: (opts.apiUrl ?? DEFAULT_API_URL).replace(/\/$/, ""),
    sessionCookieName: opts.sessionCookieName ?? DEFAULT_SESSION_COOKIE,
    refreshCookieName: opts.refreshCookieName ?? DEFAULT_REFRESH_COOKIE,
    accessCookieMaxAge: opts.accessCookieMaxAge ?? DEFAULT_ACCESS_COOKIE_MAX_AGE,
    refreshCookieMaxAge:
      opts.refreshCookieMaxAge ?? DEFAULT_REFRESH_COOKIE_MAX_AGE,
    callbackStateCookieName:
      opts.callbackStateCookieName ?? DEFAULT_CALLBACK_STATE_COOKIE,
    callbackStateCookieMaxAge:
      opts.callbackStateCookieMaxAge ?? DEFAULT_CALLBACK_STATE_COOKIE_MAX_AGE,
    pkceVerifierCookieName:
      opts.pkceVerifierCookieName ?? DEFAULT_PKCE_VERIFIER_COOKIE,
    oauthClientIdCookieName:
      opts.oauthClientIdCookieName ?? DEFAULT_OAUTH_CLIENT_ID_COOKIE,
    dpop: opts.dpop ?? false,
    dpopSealSecret: opts.dpopSealSecret ?? envDPoPSealSecret(),
    dpopCookieName: opts.dpopCookieName ?? DEFAULT_DPOP_COOKIE,
  };
}

/**
 * Constrains the `?next=` redirect target to same-origin paths so
 * /api/auth/refresh and /api/auth/callback can't be turned into open
 * redirects (`?next=https://evil`).
 */
export function safeNext(raw: string | null | undefined): string {
  if (!raw) return "/";
  if (!raw.startsWith("/")) return "/";
  if (raw.startsWith("//")) return "/";
  return raw;
}

/**
 * Thrown when token verification has no project id to bind tokens to.
 * `code` is `config_error`, so it can be told apart from an invalid token.
 */
export class AuthioProjectIdError extends Error {
  readonly code = "config_error";

  constructor(where: string) {
    super(
      `authio: ${where} needs your project id. Set AUTHIO_PROJECT_ID in your server ` +
        "environment or pass projectId. Only tooling that verifies tokens for several " +
        "projects should pass allowAnyProject: true.",
    );
    this.name = "AuthioProjectIdError";
  }
}

/**
 * Refuse to verify tokens with no project id, unless the caller opted out
 * with `allowAnyProject: true`. Call it before any JWKS work.
 */
export function assertProjectBound(
  where: string,
  projectId: string | undefined,
  allowAnyProject: boolean | undefined,
): void {
  if (projectId || allowAnyProject === true) return;
  throw new AuthioProjectIdError(where);
}

/**
 * Project ID from the `AUTHIO_PROJECT_ID` server env var, or undefined
 * when unset/blank. Never stringifies `undefined`.
 *
 * Security audit 2026-09-18 (SDK-4). auth-core signs every tenant's
 * tokens with one platform key under one fixed issuer/audience, so
 * `project_id` is the ONLY claim that distinguishes your tenant's
 * tokens from those minted in someone else's Authio project. Sign-up is
 * self-serve, so an attacker can obtain a structurally perfect token for
 * free. Every verification path in this package therefore defaults its
 * `projectId` to this value: setting `AUTHIO_PROJECT_ID` — which the
 * quickstart already requires for the Lobby redirect — now also binds
 * token verification to your tenant, with no extra code.
 */
export function envProjectId(): string | undefined {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const p = (globalThis as any).process as
    | { env?: Record<string, string | undefined> }
    | undefined;
  const id = p?.env?.AUTHIO_PROJECT_ID?.trim();
  return id || undefined;
}
