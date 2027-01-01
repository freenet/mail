import {
  expect,
  type Browser,
  type BrowserContext,
  type FrameLocator,
  type Locator,
  type Page,
  type TestInfo,
} from "@playwright/test";
import * as fs from "node:fs";
import { APP_NAME } from "./app-name";
import { TID } from "./testids";

// Shared by the specs that run on the harness's two real nodes
// (`scripts/run-isolated-nodes.sh`): driving the app, and keeping what a
// failed test's pages showed and logged.

export const GW = `http://127.0.0.1:${process.env.FREENET_ISO_GW_PORT ?? ""}`;
export const PEER = `http://127.0.0.1:${process.env.FREENET_ISO_PEER_PORT ?? ""}`;
export const BASE_URL = process.env.FREENET_EMAIL_BASE_URL ?? "";
export const CONTRACT_ID = BASE_URL.match(/\/v1\/contract\/web\/([^/]+)\//)?.[1] ?? "";
export const PEER_URL = `${PEER}/v1/contract/web/${CONTRACT_ID}/`;

export const tid = (id: string) => `[data-testid="${id}"]`;

/** Answer every host prompt with its first button (Allow). */
export function pump(origin: string): () => void {
  const answered = new Set<string>();
  const tick = async () => {
    try {
      const res = await fetch(`${origin}/permission/pending`, { headers: { Origin: origin } });
      if (!res.ok) return;
      for (const p of (await res.json()) as { nonce: string }[]) {
        if (answered.has(p.nonce)) continue;
        answered.add(p.nonce);
        await fetch(`${origin}/permission/${p.nonce}/respond`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: origin },
          body: JSON.stringify({ index: 0 }),
        });
      }
    } catch {
      // The node can be busy while it registers a delegate.
    }
  };
  const id = setInterval(tick, 200);
  return () => clearInterval(id);
}

export const app = (page: Page): FrameLocator => page.frameLocator("iframe#app");

/** What each page logged, for the helpers below. */
const consoleOf = new WeakMap<Page, string[]>();

export async function open(ctx: BrowserContext, url: string): Promise<Page> {
  const page = await ctx.newPage();
  const lines: string[] = [];
  consoleOf.set(page, lines);
  page.on("console", (m) => lines.push(m.text()));
  await page.goto(url);
  await expect(app(page).locator(".brand-name").first()).toContainText(APP_NAME, {
    timeout: 60_000,
  });
  return page;
}

/**
 * The hub's buttons and rows show once the mail delegate has answered. After a
 * load on a busy machine that takes longer than a click waits by default.
 */
export const HUB_LOAD_MS = 60_000;

export async function createIdentity(page: Page, alias: string) {
  const a = app(page);
  const inboxesReady = () =>
    (consoleOf.get(page) ?? []).filter((l) => l.includes("inbox v2: own inbox ready")).length;
  const readyBefore = inboxesReady();
  // Counted too: a deleted identity of the same name has logged this before.
  const inboxesLoaded = () =>
    (consoleOf.get(page) ?? []).filter(
      (l) => l.includes("own inbox state loaded") && l.includes(`\`${alias}\``),
    ).length;
  const loadedBefore = inboxesLoaded();
  await a.locator(tid(TID.fmIdCreate)).click({ timeout: HUB_LOAD_MS });
  await a.locator('[data-testid="fm-create-alias-input"]').fill(alias);
  await a.locator('[data-testid="fm-create-submit"]').click();
  await a.locator('[data-testid="fm-create-confirm"]').click();
  await expect(a.locator(`${tid(TID.fmIdRow)}[data-alias="${alias}"]`)).toBeVisible({
    timeout: 60_000,
  });
  // The row also shows after a failed setup, so look at the setup itself.
  await expect
    .poll(inboxesLoaded, {
      message: `${alias}'s inbox for shared addresses is published`,
      timeout: 120_000,
    })
    .toBeGreaterThan(loadedBefore);
  expect(
    (consoleOf.get(page) ?? []).filter((l) => l.includes("publishing identity") && l.includes("failed")),
    "setting up the identity hit no error",
  ).toEqual([]);
  // Before anyone opens it: a new user may share the address and leave.
  await expect
    .poll(inboxesReady, { message: `${alias}'s v2 inbox is made`, timeout: 120_000 })
    .toBeGreaterThan(readyBefore);
}

/** Back to the list of identities. */
export async function toIdentities(page: Page) {
  const a = app(page);
  if (await a.locator(tid(TID.fmApp)).isVisible().catch(() => false)) {
    const burger = a.locator(tid(TID.fmHamburger));
    if (await burger.isVisible().catch(() => false)) await burger.click();
    await a.locator(tid(TID.fmLogout)).click();
  }
}

/** The whole text "Share address" copies for `alias`. */
export async function shareOf(page: Page, alias: string): Promise<string> {
  await toIdentities(page);
  const a = app(page);
  await a.locator(`${tid(TID.fmIdRow)}[data-alias="${alias}"] ${tid(TID.fmIdShare)}`).click();
  const modal = a.locator(tid(TID.fmShareModal));
  const text = (await modal.getAttribute("data-share-text")) ?? "";
  await modal.locator(".modal-x").click();
  await expect(modal).toHaveCount(0);
  return text;
}

/** The v0.2.x address of `alias`, which the page logs when it loads that inbox. */
export function oldAddressOf(page: Page, alias: string): string {
  const line = (consoleOf.get(page) ?? []).find(
    (l) => l.includes("own inbox state loaded") && l.includes(`\`${alias}\``),
  );
  return line?.match(/key=([1-9A-HJ-NP-Za-km-z]{43,44}),/)?.[1] ?? "";
}

/**
 * Import a contact with the form on the identity list, ticking that the words
 * were compared if `verified`. Returns the name the form suggested and the six
 * words it showed.
 */
export async function importContact(page: Page, text: string, name?: string, verified = false) {
  await toIdentities(page);
  const a = app(page);
  await a.locator(tid(TID.fmContactImport)).click();
  const form = a.locator(tid(TID.fmImportContactModal));
  await form.locator("textarea").fill(text);
  const words = form.locator(`${tid(TID.fmImportFp)} .verify-word .w`);
  await expect(words, "the inbox at the address was read").toHaveCount(6, { timeout: 120_000 });
  const shown = (await words.allTextContents()).join("-");
  const alias = form.locator("#import-alias-input");
  const suggested = await alias.inputValue();
  if (name) await alias.fill(name);
  if (verified) await form.locator('[data-testid="fm-verify-check"]').click();
  await form.locator(tid(TID.fmImportSubmit)).click();
  await expect(form).toHaveCount(0);
  await expect(
    a.locator(`[data-testid="contact-row"][data-alias="${name ?? suggested}"]`),
  ).toBeVisible({ timeout: 30_000 });
  return { suggested, words: shown };
}

export async function openIdentity(page: Page, alias: string) {
  const a = app(page);
  await toIdentities(page);
  await a
    .locator(`${tid(TID.fmIdRow)}[data-alias="${alias}"] ${tid(TID.fmIdOpen)}`)
    .first()
    .click({ timeout: HUB_LOAD_MS });
  await a.locator(tid(TID.fmApp)).waitFor({ timeout: 30_000 });
}

export async function settings(page: Page) {
  const a = app(page);
  if (!(await a.locator(tid(TID.fmV2AddInput)).isVisible().catch(() => false))) {
    await a.locator(tid(TID.fmSettingsBtn)).click();
    await a.locator(`${tid(TID.fmSettingsNavItem)}[data-screen="address"]`).click();
  }
  await expect(a.locator(tid(TID.fmV2InboxState))).toHaveAttribute("data-ready", "true", {
    timeout: 120_000,
  });
}

export async function closeSettings(page: Page) {
  await app(page).locator(tid(TID.fmSettingsBack)).click();
}

export async function addressOf(page: Page): Promise<string> {
  await settings(page);
  const shown = (await app(page).locator(tid(TID.fmV2Address)).innerText()).trim();
  await closeSettings(page);
  return shown.slice(shown.lastIndexOf("@") + 1);
}

export async function addContact(page: Page, input: string, name: string): Promise<Locator> {
  await settings(page);
  const a = app(page);
  await a.locator(tid(TID.fmV2AddInput)).fill(input);
  await a.locator(tid(TID.fmV2AddName)).fill(name);
  await a.locator(tid(TID.fmV2AddSubmit)).click();
  const result = a.locator(tid(TID.fmV2AddResult));
  await expect(result).toBeVisible({ timeout: 120_000 });
  return result;
}

export async function compose(page: Page, to: string, subject: string) {
  const a = app(page);
  const burger = a.locator(tid(TID.fmHamburger));
  if (await burger.isVisible().catch(() => false)) await burger.click();
  await a.locator(tid(TID.fmComposeBtn)).click();
  const sheet = a.locator(tid(TID.fmComposeSheet));
  await sheet.waitFor({ timeout: 10_000 });
  await sheet.locator('input[placeholder="alias or address"]').fill(to);
  await sheet.locator('input[placeholder="subject"]').fill(subject);
  await sheet.locator("textarea.sheet-textarea").fill(`body of ${subject}`);
  return sheet;
}

export async function clickSend(page: Page): Promise<Locator> {
  const outcome = app(page).locator(tid(TID.fmV2Outcome));
  // The outcome shows only for its sender, so another identity has none yet.
  const seq = async () =>
    Number((await outcome.getAttribute("data-seq", { timeout: 1_000 }).catch(() => null)) ?? "0");
  const before = await seq();
  await app(page).locator(tid(TID.fmSend)).click();
  await expect.poll(seq, { timeout: 240_000 }).toBeGreaterThan(before);
  return outcome;
}

export async function send(page: Page, to: string, subject: string): Promise<Locator> {
  await compose(page, to, subject);
  return clickSend(page);
}

/**
 * `subject` waits in the new-contacts queue; accept its sender. A sender who
 * is not a contact yet is saved as `name`, or under the name the form suggests.
 */
export async function accepts(page: Page, subject: string, contact = false, name?: string) {
  await settings(page);
  const a = app(page);
  const row = a.locator(`${tid(TID.fmV2QueueRow)}[data-title="${subject}"]`);
  await expect(row, `${subject} is in the new-contacts queue`).toBeVisible({ timeout: 180_000 });
  await row.locator(tid(TID.fmV2QueueAccept)).click();
  if (!contact) {
    if (name) await row.locator(tid(TID.fmV2QueuePetname)).fill(name);
    await row.locator(tid(TID.fmV2QueueConfirm)).click();
  }
  await expect(row).toHaveCount(0, { timeout: 240_000 });
  await expect(a.locator(tid(TID.fmV2Queue))).toContainText("Accepted");
  await closeSettings(page);
}

/** The row of `subject` in the open folder's list. */
export const listed = (page: Page, subject: string): Locator =>
  app(page).locator(`${tid(TID.fmList)} article`, { hasText: subject });

export async function sees(page: Page, subject: string) {
  await expect(listed(page, subject), `${subject} is in the inbox`).toBeVisible({
    timeout: 180_000,
  });
}

/** Open `subject` from the list; its row in the open conversation. */
export async function openMessage(page: Page, subject: string): Promise<Locator> {
  await listed(page, subject).click();
  const row = app(page)
    .locator(tid(TID.fmThreadContainer))
    .locator(tid(TID.fmThreadRow), { hasText: subject })
    .first();
  await row.waitFor({ timeout: 10_000 });
  return row;
}

export async function openFolder(page: Page, folder: "inbox" | "sent" | "drafts" | "archive") {
  const button = app(page).locator(`[data-testid="fm-folder-${folder}"]`);
  await button.click();
  await expect(button).toHaveClass(/\bactive\b/);
}

/** Wait until the page says that the node has answered every save. */
export async function saved(page: Page) {
  await expect(app(page).locator("html"), "no save is in flight").toHaveAttribute(
    "data-pending-saves",
    "0",
    { timeout: 30_000 },
  );
}

/** Reload once every save is answered. */
export async function reloadSaved(page: Page) {
  await saved(page);
  await page.reload();
  await expect(app(page).locator(".brand-name").first()).toContainText(APP_NAME, {
    timeout: 60_000,
  });
}

type Evidence = {
  newContext: Browser["newContext"];
  contexts: BrowserContext[];
  lines: string[];
  // Taken when a context closes: tests close theirs in `finally`, before
  // `afterEach` can look at a page. Written out only if the test failed.
  snapshots: { name: string; body: string | Buffer; contentType: string }[];
};
const EVIDENCE = new WeakMap<Browser, Evidence>();

async function snapshotPages(ctx: BrowserContext, label: string, ev: Evidence) {
  for (const [j, page] of ctx.pages().entries()) {
    if (page.isClosed()) continue;
    const name = `${label}-page${j}`;
    const shot = await page.screenshot({ fullPage: true }).catch(() => null);
    if (shot) ev.snapshots.push({ name: `${name}.png`, body: shot, contentType: "image/png" });
    const app = await page
      .$("iframe#app")
      .then((el) => el?.contentFrame() ?? null)
      .catch(() => null);
    const html = await (app ?? page.mainFrame()).content().catch(() => null);
    if (html) ev.snapshots.push({ name: `${name}.html`, body: html, contentType: "text/html" });
  }
}

function watchContext(ctx: BrowserContext, ev: Evidence) {
  const label = `ctx${ev.contexts.length}`;
  ev.contexts.push(ctx);
  const close = ctx.close.bind(ctx);
  ctx.close = async (options) => {
    await snapshotPages(ctx, label, ev);
    return close(options);
  };
  const watchPage = (p: Page) => {
    p.on("console", (m) =>
      ev.lines.push(`[${label}:${m.type()}] ${m.text()}`),
    );
    p.on("pageerror", (e) => ev.lines.push(`[${label}:pageerror] ${e.message}`));
    // A page that restarts mid-test loses its in-memory state; these say why.
    p.on("framenavigated", (f) =>
      ev.lines.push(
        `[${label}:navigated] ${f === p.mainFrame() ? "top" : "frame"} ${f.url()}`,
      ),
    );
    p.on("crash", () => ev.lines.push(`[${label}:crash]`));
    // A dialog listener turns off Playwright's own handling, so do what it
    // does: let a leave-page prompt through and dismiss anything else.
    p.on("dialog", (d) => {
      ev.lines.push(`[${label}:dialog] ${d.type()} ${d.message()}`);
      void (d.type() === "beforeunload" ? d.accept() : d.dismiss()).catch(() => {});
    });
    p.on("close", () => ev.lines.push(`[${label}:close]`));
  };
  ctx.pages().forEach(watchPage);
  ctx.on("page", watchPage);
}

export async function recordEvidence(browser: Browser, context: BrowserContext) {
  const ev: Evidence = {
    newContext: browser.newContext.bind(browser),
    contexts: [],
    lines: [],
    snapshots: [],
  };
  EVIDENCE.set(browser, ev);
  watchContext(context, ev);
  browser.newContext = async (options) => {
    const ctx = await ev.newContext(options);
    watchContext(ctx, ev);
    return ctx;
  };
}

export async function attachEvidence(browser: Browser, testInfo: TestInfo) {
  const ev = EVIDENCE.get(browser);
  if (!ev) return;
  browser.newContext = ev.newContext;
  EVIDENCE.delete(browser);
  if (testInfo.status === testInfo.expectedStatus) return;
  // Written as files: test-results/ is uploaded, and an attachment with only
  // a body is kept by a reporter, which CI does not upload.
  const keep = async (name: string, body: string | Buffer, contentType: string) => {
    const file = testInfo.outputPath(name);
    fs.writeFileSync(file, body);
    await testInfo.attach(name, { path: file, contentType });
  };
  for (const [i, ctx] of ev.contexts.entries()) {
    await snapshotPages(ctx, `ctx${i}`, ev);
  }
  for (const snap of ev.snapshots) await keep(snap.name, snap.body, snap.contentType);
  await keep("console.txt", ev.lines.join("\n"), "text/plain");
  console.log(`── console of failed test "${testInfo.title}" ──`);
  for (const line of ev.lines) console.log(line);
}
