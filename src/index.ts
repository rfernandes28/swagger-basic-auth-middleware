import { createHmac, timingSafeEqual } from "node:crypto";
import type { NextFunction, Request, RequestHandler, Response } from "express";

export interface BasicAuthCredentials {
  username: string;
  password: string;
}

export interface SwaggerDocsAuthLogger {
  debug?: (message: string) => void;
  error?: (message: string) => void;
}

export interface SwaggerDocsAuthBranding {
  appName?: string;
  loginTitle?: string;
  loginSubtitle?: string;
  loginErrorMessage?: string;
  usernameLabel?: string;
  passwordLabel?: string;
  submitButtonLabel?: string;
  faviconHref?: string;
  logoHref?: string;
}

export interface SwaggerDocsAuthOptions {
  credentials: BasicAuthCredentials;
  serverPath?: string;
  docsPath?: string | string[]; // Allow single or multiple paths
  cookieName?: string;
  logger?: SwaggerDocsAuthLogger;
  branding?: SwaggerDocsAuthBranding;
}

interface ResolvedBranding {
  appName: string;
  loginTitle: string;
  loginSubtitle: string;
  loginErrorMessage: string;
  usernameLabel: string;
  passwordLabel: string;
  submitButtonLabel: string;
  faviconHref?: string;
  logoHref?: string;
}

const DEFAULT_COOKIE_NAME = "swagger_docs_auth";
const DEFAULT_DOCS_PATH = "/docs";

function normalizeServerPath(serverPath?: string): string {
  if (!serverPath || serverPath === "/") {
    return "";
  }

  const prefixedPath = serverPath.startsWith("/")
    ? serverPath
    : `/${serverPath}`;
  return prefixedPath.endsWith("/") ? prefixedPath.slice(0, -1) : prefixedPath;
}

function parseCookies(cookieHeader?: string): Record<string, string> {
  if (!cookieHeader) {
    return {};
  }

  return cookieHeader
    .split(";")
    .reduce<Record<string, string>>((accumulator, cookiePart) => {
      const separatorIndex = cookiePart.indexOf("=");

      if (separatorIndex < 0) {
        return accumulator;
      }

      const key = cookiePart.slice(0, separatorIndex).trim();
      const rawValue = cookiePart.slice(separatorIndex + 1).trim();

      try {
        accumulator[key] = decodeURIComponent(rawValue);
      } catch {
        accumulator[key] = rawValue;
      }

      return accumulator;
    }, {});
}

function timingSafeStringCompare(
  expectedValue: string,
  actualValue: string,
): boolean {
  const expectedBuffer = Buffer.from(expectedValue);
  const actualBuffer = Buffer.from(actualValue);

  if (expectedBuffer.length !== actualBuffer.length) {
    return false;
  }

  return timingSafeEqual(expectedBuffer, actualBuffer);
}

function normalizeUsername(usernameValue: string): string {
  return usernameValue.trim();
}

function normalizeSecret(secretValue: string): string {
  // Docker Compose may require escaping literal '$' as '$$'.
  return secretValue.replace(/\$\$/g, "$");
}

function parseBasicAuthHeader(
  authorizationHeader?: string,
): BasicAuthCredentials | null {
  if (!authorizationHeader?.startsWith("Basic ")) {
    return null;
  }

  try {
    const encodedCredentials = authorizationHeader.slice(6).trim();
    const decodedCredentials = Buffer.from(
      encodedCredentials,
      "base64",
    ).toString("utf8");
    const separatorIndex = decodedCredentials.indexOf(":");

    if (separatorIndex < 0) {
      return null;
    }

    return {
      username: decodedCredentials.slice(0, separatorIndex),
      password: decodedCredentials.slice(separatorIndex + 1),
    };
  } catch {
    return null;
  }
}

function createAuthCookieValue(username: string, password: string): string {
  const signature = createHmac("sha256", password)
    .update(username)
    .digest("hex");
  const payload = `${username}:${signature}`;
  return Buffer.from(payload).toString("base64url");
}

function isValidAuthCookie(
  cookieValue: string | undefined,
  expectedUsername: string,
  expectedPassword: string,
): boolean {
  if (!cookieValue) {
    return false;
  }

  try {
    const decodedValue = Buffer.from(cookieValue, "base64url").toString("utf8");
    const separatorIndex = decodedValue.indexOf(":");

    if (separatorIndex < 0) {
      return false;
    }

    const username = decodedValue.slice(0, separatorIndex);
    const signature = decodedValue.slice(separatorIndex + 1);
    const expectedSignature = createHmac("sha256", expectedPassword)
      .update(expectedUsername)
      .digest("hex");

    return (
      timingSafeStringCompare(expectedUsername, username) &&
      timingSafeStringCompare(expectedSignature, signature)
    );
  } catch {
    return false;
  }
}

function isSecureRequest(request: Request): boolean {
  if (request.secure) {
    return true;
  }

  const forwardedProtoHeader = request.headers["x-forwarded-proto"];

  if (Array.isArray(forwardedProtoHeader)) {
    return forwardedProtoHeader.includes("https");
  }

  return forwardedProtoHeader === "https";
}

function buildAuthCookieHeader(
  cookieName: string,
  authCookieValue: string,
  secure: boolean,
): string {
  const secureDirective = secure ? "; Secure" : "";
  return `${cookieName}=${encodeURIComponent(authCookieValue)}; Path=/; HttpOnly; SameSite=Lax${secureDirective}`;
}

function buildClearAuthCookieHeader(
  cookieName: string,
  secure: boolean,
): string {
  const secureDirective = secure ? "; Secure" : "";
  return `${cookieName}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureDirective}`;
}

function isDocsPathOrChild(
  pathname: string,
  docsPaths: string | string[],
): boolean {
  const paths = Array.isArray(docsPaths) ? docsPaths : [docsPaths];
  return paths.some(
    (docsPath) => pathname === docsPath || pathname.startsWith(`${docsPath}/`),
  );
}

function isDocsRequest(
  request: Request,
  docsPaths: string | string[],
): boolean {
  const originalPathname = request.originalUrl.split("?")[0];
  return (
    isDocsPathOrChild(request.baseUrl, docsPaths) ||
    isDocsPathOrChild(request.path, docsPaths) ||
    isDocsPathOrChild(originalPathname, docsPaths)
  );
}

function resolveRequestDocsPath(
  request: Request,
  docsPaths: string | string[],
): string | null {
  const paths = Array.isArray(docsPaths) ? docsPaths : [docsPaths];
  const originalPathname = request.originalUrl.split("?")[0];
  const candidates = [request.baseUrl, request.path, originalPathname];

  for (const candidate of candidates) {
    const match = paths.find(
      (docsPath) =>
        candidate === docsPath || candidate.startsWith(`${docsPath}/`),
    );

    if (match) {
      return match;
    }
  }

  return null;
}

function sanitizeNextPath(
  nextPathValue: unknown,
  docsPaths: string | string[],
): string {
  if (typeof nextPathValue !== "string") {
    return Array.isArray(docsPaths) ? docsPaths[0] : docsPaths;
  }

  if (!nextPathValue.startsWith("/") || nextPathValue.includes("://")) {
    return Array.isArray(docsPaths) ? docsPaths[0] : docsPaths;
  }

  const nextPathname = nextPathValue.split("?")[0];
  return isDocsPathOrChild(nextPathname, docsPaths)
    ? nextPathValue
    : Array.isArray(docsPaths)
      ? docsPaths[0]
      : docsPaths;
}

function resolveBranding(
  branding: SwaggerDocsAuthBranding | undefined,
): ResolvedBranding {
  return {
    appName: branding?.appName ?? "Docs",
    loginTitle: branding?.loginTitle ?? "Acceder a Docs",
    loginSubtitle:
      branding?.loginSubtitle ??
      "Autenticacion requerida para la documentacion.",
    loginErrorMessage:
      branding?.loginErrorMessage ??
      "Credenciales invalidas. Intenta nuevamente.",
    usernameLabel: branding?.usernameLabel ?? "Nombre de usuario",
    passwordLabel: branding?.passwordLabel ?? "Contrasena",
    submitButtonLabel: branding?.submitButtonLabel ?? "Entrar",
    faviconHref: branding?.faviconHref,
    logoHref: branding?.logoHref,
  };
}

function renderLoginHtml(
  nextPath: string,
  hasError: boolean,
  formActionPath: string,
  branding: ResolvedBranding,
): string {
  const errorBlock = hasError
    ? `<p class="error-message">${branding.loginErrorMessage}</p>`
    : "";
  const faviconTag = branding.faviconHref
    ? `<link rel="icon" type="image/png" href="${branding.faviconHref}" />`
    : "";
  const logoBlock = branding.logoHref
    ? `<img class="brand" src="${branding.logoHref}" alt="${branding.appName}" />`
    : "";

  return `<!doctype html>
<html lang="es">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    ${faviconTag}
    <title>${branding.appName}</title>
    <style>
      :root {
        --bg-1: #0b0f19;
        --bg-2: #18243d;
        --surface: rgba(12, 18, 34, 0.82);
        --text: #eef2ff;
        --muted: #9ca8c8;
        --accent: #4f93ff;
        --accent-strong: #2768d8;
        --border: rgba(148, 171, 222, 0.26);
        --danger: #ff9f9f;
      }

      * {
        box-sizing: border-box;
      }

      body {
        margin: 0;
        min-height: 100vh;
        display: grid;
        place-items: center;
        color: var(--text);
        background: radial-gradient(circle at 20% 20%, #243f6f 0%, transparent 42%),
          radial-gradient(circle at 84% 12%, #0c8d84 0%, transparent 40%),
          linear-gradient(165deg, var(--bg-1), var(--bg-2));
        font-family: 'Segoe UI', 'Trebuchet MS', sans-serif;
      }

      .card {
        width: min(92vw, 420px);
        padding: 28px;
        border: 1px solid var(--border);
        border-radius: 18px;
        background: var(--surface);
        box-shadow: 0 18px 45px rgba(0, 0, 0, 0.4);
        backdrop-filter: blur(6px);
      }

      .brand {
        display: block;
        width: 180px;
        height: auto;
        margin: 10px 85px 25px;
      }

      h1 {
        margin: 0;
        font-size: 1.35rem;
      }

      p {
        margin: 8px 0 0;
        color: var(--muted);
        font-size: 0.95rem;
      }

      .error-message {
        margin-top: 14px;
        color: var(--danger);
      }

      form {
        margin-top: 20px;
        display: grid;
        gap: 14px;
      }

      label {
        display: grid;
        gap: 8px;
        font-size: 0.9rem;
      }

      input {
        width: 100%;
        border: 1px solid var(--border);
        border-radius: 12px;
        background: rgba(255, 255, 255, 0.06);
        color: var(--text);
        padding: 11px 12px;
        outline: none;
      }

      .password-field {
        position: relative;
      }

      .password-field input {
        padding-right: 56px;
      }

      .password-toggle {
        position: absolute;
        top: 50%;
        right: 8px;
        transform: translateY(-50%);
        border: 1px solid var(--border);
        background: rgba(255, 255, 255, 0.1);
        color: var(--text);
        border-radius: 10px;
        padding: 5px 10px;
        margin: 0;
        cursor: pointer;
        font-size: 0.85rem;
      }

      .password-toggle:hover {
        filter: brightness(1.08);
      }

      input:focus {
        border-color: var(--accent);
        box-shadow: 0 0 0 3px rgba(79, 147, 255, 0.2);
      }

      .submit-button {
        margin-top: 8px;
        border: 0;
        border-radius: 12px;
        padding: 12px 14px;
        color: white;
        background: linear-gradient(135deg, var(--accent), var(--accent-strong));
        font-weight: 600;
        cursor: pointer;
      }

      .submit-button:hover {
        filter: brightness(1.06);
      }

      .icon-attribution {
        margin-top: 12px;
        color: var(--muted);
        font-size: 0.8rem;
        line-height: 1.4;
      }

      .icon-attribution a {
        color: #8fc0ff;
      }
    </style>
  </head>
  <body>
    <section class="card" aria-label="Acceso a documentacion">
      ${logoBlock}
      <h1>${branding.loginTitle}</h1>
      <p>${branding.loginSubtitle}</p>
      ${errorBlock}
      <form method="post" action="${formActionPath}">
        <input type="hidden" name="next" value="${nextPath}" />
        <label>
          ${branding.usernameLabel}
          <input name="username" type="text" autocomplete="username" required />
        </label>
        <label>
          ${branding.passwordLabel}
          <div class="password-field">
            <input id="password-input" name="password" type="password" autocomplete="current-password" required />
            <button id="password-toggle" class="password-toggle" type="button" aria-label="Mostrar contrasena" aria-pressed="false">Ver</button>
          </div>
        </label>
        <button class="submit-button" type="submit">${branding.submitButtonLabel}</button>
      </form>
      
    </section>
    <script>
      const passwordInput = document.getElementById('password-input');
      const passwordToggle = document.getElementById('password-toggle');
      if (passwordInput && passwordToggle) {
        passwordToggle.addEventListener('click', () => {
          const isHidden = passwordInput.type === 'password';
          passwordInput.type = isHidden ? 'text' : 'password';
          passwordToggle.textContent = isHidden ? 'Ocultar' : 'Ver';
          passwordToggle.setAttribute('aria-pressed', String(isHidden));
          passwordToggle.setAttribute('aria-label', isHidden ? 'Ocultar contrasena' : 'Mostrar contrasena');
        });
      }
    </script>
  </body>
</html>`;
}

function resolveDocsPaths(
  normalizedServerPath: string,
  docsPathOption?: string | string[],
): string[] {
  const docsPaths = Array.isArray(docsPathOption)
    ? docsPathOption
    : [docsPathOption ?? DEFAULT_DOCS_PATH];

  return docsPaths.map((docsPath) => {
    if (!docsPath.startsWith("/")) {
      throw new Error('docsPath must start with "/".');
    }

    if (normalizedServerPath && docsPath.startsWith(normalizedServerPath)) {
      return docsPath;
    }

    return `${normalizedServerPath}${docsPath}`;
  });
}

export function createSwaggerDocsAuthMiddleware(
  options: SwaggerDocsAuthOptions,
): RequestHandler {
  const expectedUsername = normalizeUsername(options.credentials.username);
  const expectedPassword = normalizeSecret(options.credentials.password);
  const cookieName = options.cookieName ?? DEFAULT_COOKIE_NAME;
  const logger = options.logger;

  if (!expectedUsername || !expectedPassword) {
    throw new Error("Swagger docs auth credentials are required.");
  }

  const normalizedServerPath = normalizeServerPath(options.serverPath);
  const docsPaths = resolveDocsPaths(normalizedServerPath, options.docsPath);

  const branding = resolveBranding(options.branding);

  return (request: Request, response: Response, next: NextFunction): void => {
    const shouldForceRelogin =
      request.path === "/logout" ||
      request.query.relogin === "1" ||
      request.query.logout === "1";
    const isDocsRoute = isDocsRequest(request, docsPaths);
    const requestDocsPath =
      resolveRequestDocsPath(request, docsPaths) ?? docsPaths[0];

    logger?.debug?.(
      `Request received: method=${request.method}, path=${request.path}`,
    );

    if (request.method === "GET" && isDocsRoute && shouldForceRelogin) {
      response.setHeader(
        "Set-Cookie",
        buildClearAuthCookieHeader(cookieName, isSecureRequest(request)),
      );
      response
        .status(401)
        .type("html")
        .send(
          renderLoginHtml(requestDocsPath, false, requestDocsPath, branding),
        );
      return;
    }

    const cookieMap = parseCookies(request.headers.cookie);
    const authCookie = cookieMap[cookieName];

    if (isValidAuthCookie(authCookie, expectedUsername, expectedPassword)) {
      next();
      return;
    }

    if (request.method === "POST" && isDocsRoute) {
      const body = request.body as Record<string, unknown> | undefined;
      const usernameRaw =
        typeof body?.username === "string" ? body.username : "";
      const username = normalizeUsername(usernameRaw);
      const password = typeof body?.password === "string" ? body.password : "";
      const nextPath = sanitizeNextPath(body?.next, docsPaths);

      const usernameMatch = timingSafeStringCompare(expectedUsername, username);
      const passwordMatch = timingSafeStringCompare(expectedPassword, password);

      if (usernameMatch && passwordMatch) {
        const authCookieValue = createAuthCookieValue(
          expectedUsername,
          expectedPassword,
        );
        response.setHeader(
          "Set-Cookie",
          buildAuthCookieHeader(
            cookieName,
            authCookieValue,
            isSecureRequest(request),
          ),
        );
        response.redirect(nextPath);
        return;
      }

      response
        .status(401)
        .type("html")
        .send(renderLoginHtml(nextPath, true, requestDocsPath, branding));
      return;
    }

    if (request.method === "GET" && isDocsRoute) {
      const nextPath = sanitizeNextPath(request.originalUrl, docsPaths);
      response
        .status(401)
        .type("html")
        .send(renderLoginHtml(nextPath, false, requestDocsPath, branding));
      return;
    }

    const credentials = parseBasicAuthHeader(request.headers.authorization);

    if (
      !credentials ||
      !timingSafeStringCompare(expectedUsername, credentials.username) ||
      !timingSafeStringCompare(expectedPassword, credentials.password)
    ) {
      response.status(401).json({
        statusCode: 401,
        message: "Authentication required.",
      });
      return;
    }

    next();
  };
}
