/**
 * Strict Trusted Types policy (`times-app`) required by CSP:
 * `require-trusted-types-for 'script'; trusted-types times-app`.
 *
 * Only exact same-origin script URLs are permitted (currently `/sw.js`).
 * HTML and Script sinks are never used anywhere in the application.
 */

interface TrustedTypePolicyLike {
  createScriptURL(input: string): unknown;
}

interface TrustedTypesGlobal {
  createPolicy(
    name: string,
    rules: {
      createScriptURL?: (input: string) => string;
    },
  ): TrustedTypePolicyLike;
}

let cachedPolicy: TrustedTypePolicyLike | null | undefined;

function getPolicy(): TrustedTypePolicyLike | null {
  if (cachedPolicy !== undefined) return cachedPolicy;
  const tt = (globalThis as unknown as { trustedTypes?: TrustedTypesGlobal }).trustedTypes;
  if (!tt || typeof tt.createPolicy !== "function") {
    cachedPolicy = null;
    return null;
  }
  cachedPolicy = tt.createPolicy("times-app", {
    createScriptURL(input: string): string {
      const resolved = new URL(input, location.origin);
      if (resolved.origin !== location.origin || resolved.pathname !== "/sw.js") {
        throw new TypeError(`Blocked untrusted script URL: ${input}`);
      }
      return resolved.pathname;
    },
  });
  return cachedPolicy;
}

export function trustedServiceWorkerUrl(): string {
  const policy = getPolicy();
  if (!policy) return "/sw.js";
  return policy.createScriptURL("/sw.js") as string;
}
