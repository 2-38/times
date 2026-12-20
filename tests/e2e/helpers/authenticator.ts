import type { BrowserContext, CDPSession, Page } from "@playwright/test";

export interface VirtualAuthenticator {
  authenticatorId: string;
  client: CDPSession;
}

const installedByContext = new WeakMap<BrowserContext, VirtualAuthenticator>();

export async function installVirtualAuthenticator(
  page: Page,
  options: { hasPrf?: boolean } = {},
): Promise<VirtualAuthenticator> {
  const existing = installedByContext.get(page.context());
  if (existing) return existing;

  const client = await page.context().newCDPSession(page);
  await client.send("WebAuthn.enable", { enableUI: false });
  const { authenticatorId } = await client.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
      hasPrf: options.hasPrf ?? true,
    },
  });
  const auth = { authenticatorId, client };
  installedByContext.set(page.context(), auth);
  return auth;
}
