import { test, expect } from "@playwright/test";
import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { APP_NAME } from "./app-name";
import {
  accepts,
  addressOf,
  app,
  attachEvidence,
  BASE_URL,
  clickSend,
  CONTRACT_ID,
  createIdentity,
  HUB_LOAD_MS,
  GW,
  importContact,
  listed,
  open,
  openFolder,
  openIdentity,
  openMessage,
  PEER,
  PEER_URL,
  pump,
  recordEvidence,
  reloadSaved,
  saved,
  sees,
  send,
  settings,
  shareOf,
  tid,
  toIdentities,
} from "./live-harness";
import { TID } from "./testids";

// What the app keeps on a real node: identities, drafts, settings and mail
// (sent, read, archived, deleted) across reloads and tabs. Run by
// `cargo make test-e2e-inbox-v2`, whose build sends as a release does, so these
// go on running once the UI embeds a frozen release delegate, which
// `live-node.spec.ts` (the v0.2.x way) cannot.
//
// The nodes are shared with `inbox-v2-live.spec.ts`, so identities from other
// tests are listed too: every test makes its own under a name of its own.

// A second attempt would meet what the first one left on the node. The timeout
// is longer than the waits inside, so a slow step fails with its own message.
test.describe.configure({ retries: 0, timeout: 600_000 });

// Several sends between two nodes, each of which may take minutes.
const MAIL_TEST_MS = 1_800_000;

type Box = { x: number; y: number; w: number; h: number };

const GW_LOG_DIR = process.env.FREENET_ISO_GW_LOG_DIR ?? "";
const PEER_LOG_DIR = process.env.FREENET_ISO_PEER_LOG_DIR ?? "";

/** Whether a line of the node's logs matches `re` and holds `text`. */
function logHas(dir: string, re: RegExp, text = ""): boolean {
  const names = fs.readdirSync(dir).filter((name) => name.startsWith("freenet."));
  // Tests here ask that a line is absent: no log at all must not pass.
  if (names.length === 0) throw new Error(`no node log in ${dir}`);
  return names.some((name) =>
    fs
      .readFileSync(path.join(dir, name), "utf8")
      .split("\n")
      .some((line) => re.test(line) && line.includes(text)),
  );
}

/** The code hash of the delegate this build's page embeds, before and after a freeze. */
function embeddedDelegateHash(): string {
  const node = path.join(__dirname, "../src/mail_delegate/node.rs");
  const file = fs
    .readFileSync(node, "utf8")
    .match(/include_str!\("([^"]*published-contract\/[^"]*mail_delegate_code_hash)"\)/)?.[1];
  if (!file) throw new Error("node.rs names no committed mail delegate");
  const hash = fs.readFileSync(path.join(path.dirname(node), file), "utf8").trim();
  if (!hash) throw new Error(`${file} is empty`);
  return hash;
}

test.describe("Live node state", () => {
  test.skip(!CONTRACT_ID, "needs `cargo make test-e2e-inbox-v2`");

  test.beforeEach(async ({ browser, context }, testInfo) => {
    test.skip(testInfo.project.name !== "chromium", "runs on chromium only");
    await recordEvidence(browser, context);
  });

  test.afterEach(async ({ browser }, testInfo) => {
    await attachEvidence(browser, testInfo);
  });

  test("create identity → reload persists → backup leaves the sandbox", async ({
    context,
  }) => {
    // Pump permission responses in the background: any time the gateway
    // surfaces a pending nonce, auto-click index 0 (the "allow" button).
    // Ends when the test scope ends.
    const stopPermissionPump = pump(GW);
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const alias = `create${run}`;

    try {
      const page = await open(context, BASE_URL);
      const app = page.frameLocator("iframe#app");

      // ── Step 1: create identity ─────────────────────────────────────
      // Pre-login first-run shows two action-cards. Click the create one,
      // which lands on the alias-input form; the legacy "John Smith"
      // placeholder is replaced with `e.g. mira`.
      await app.locator('[data-testid="fm-id-create"]').click({ timeout: HUB_LOAD_MS });
      await app
        .locator('[data-testid="fm-create-alias-input"]')
        .fill(alias);
      // Form stage's "Generate" button → reveal stage → "Continue to inbox".
      await app.locator('[data-testid="fm-create-submit"]').click();
      await app.locator('[data-testid="fm-create-confirm"]').click();

      // Regression for #76: identity must appear without a manual
      // reload. PR #88 fixed `LoginController.updated` not firing on
      // CreateIdentity. The reload-tolerant fallback this test used
      // to carry hid the bug — assert directly that alice is visible
      // within the first-run keygen + delegate round-trip window.
      const alice = app.locator(
        `[data-testid="fm-id-row"][data-alias="${alias}"]`,
      );
      await expect(
        alice,
        "identity must appear without reload (regression for #76)",
      ).toBeVisible({ timeout: 30_000 });

      // ── Step 2: reload-persistence (covers PR #37) ────────────────
      await page.reload();
      const appAfterReload = page.frameLocator("iframe#app");
      await expect(
        appAfterReload.locator(".brand-name").first(),
        "app re-mounts after reload",
      ).toContainText(APP_NAME, { timeout: 60_000 });
      await expect(
        appAfterReload.locator(
          `[data-testid="fm-id-row"][data-alias="${alias}"]`,
        ),
        "identity persists across reload",
      ).toBeVisible({ timeout: 30_000 });

      // ── Step 3: the identity was created by the mail delegate ─────
      // The page holds no seeds, so the identity that survived the reload
      // above can only live in the unified mail delegate. Prove that
      // delegate's own code ran on this node: the first time a node runs a
      // delegate it compiles the module and logs "Module cache miss —
      // compiling" with the code hash (info level, freenet >= 0.2.151).
      // Fresh iso nodes start with an empty module cache, so the line is
      // always there, and it names exactly the delegate the UI embeds. An
      // earlier spec of the run may have caused it: it shows that this
      // delegate ran here, the reload above that this identity was kept.
      // (A UI `log::info` line would not do: in the browser it goes to the
      // console only, never to the gateway log.)
      const codeHash = embeddedDelegateHash();
      await expect
        .poll(
          () =>
            logHas(GW_LOG_DIR, /Module cache miss/, codeHash),
          {
            message:
              "expected the gateway to compile and run the mail delegate " +
              `(code hash ${codeHash})`,
            timeout: 30_000,
          },
        )
        .toBe(true);

      // ── Step 4: regression for #78 (Init/CreateIdentity race) ─────
      // The lazy-init delegate fix (6757631) treats a missing secret
      // as `IdentityManagement::default()`, so a CreateIdentity that
      // wins the race against Init must NOT log `secret not found`
      // anymore. Symptom on regression: identity appears to commit
      // but then doesn't persist; gateway log is the canonical
      // signal.
      expect(
        logHas(GW_LOG_DIR, /secret not found/i),
        "no `secret not found` (regression for #78 — Init/CreateIdentity race)",
      ).toBe(false);

      // ── Step 5: regression for #77 (export download blocked) ──────
      // freenet-core#4008 (`allow-downloads` in iframe sandbox) shipped
      // in v0.2.54. PR #194 then moved the actual download to a
      // shell-page proxy: the sandboxed app-frame has an opaque origin
      // and `<a download>` either silently fails (Firefox) or saves
      // unreachably (Chrome). Inside the iframe the app posts the
      // payload to the parent shell via `__freenet_shell__: true,
      // type: "download"`; the gateway shell page does the actual
      // download from its own origin (handler in freenet-core
      // path_handlers.rs).
      //
      // Asserting `page.waitForEvent("download")` is brittle here —
      // depends on which frame fires the event under the shell-proxy
      // path. The contract that PR #194 ships is the postMessage
      // payload itself, so assert on that instead. Install the listener
      // on the shell page BEFORE the click so we don't race the post.
      // Two-step pattern: install captures the next matching message on
      // `window.__fm_proxy_download__`; await polls for it.
      //
      // Since the copyable-recovery-key change the "↓" button opens the
      // backup panel instead of downloading at once: the download is the
      // panel's secondary "Download as .txt" action, carrying the
      // `fmail-key-1:` recovery key as text/plain rather than JSON.
      await page.evaluate(() => {
        const w = window as unknown as { __fm_proxy_download__?: unknown };
        w.__fm_proxy_download__ = undefined;
        window.addEventListener("message", function handler(ev: MessageEvent) {
          const data = ev.data as Record<string, unknown> | null;
          if (!data || typeof data !== "object") return;
          if (data.__freenet_shell__ !== true || data.type !== "download")
            return;
          window.removeEventListener("message", handler);
          let text = "";
          try {
            text = typeof data.base64 === "string" ? atob(data.base64) : "";
          } catch {
            text = "";
          }
          w.__fm_proxy_download__ = {
            filename: String(data.filename ?? ""),
            mimeType: String(data.mimeType ?? ""),
            text,
          };
        });
      });
      await appAfterReload
        .locator(
          `[data-testid="fm-id-row"][data-alias="${alias}"] [data-testid="fm-id-backup"]`,
        )
        .click();
      const backupPanel = appAfterReload.locator('[data-testid="fm-backup-panel"]');
      await expect(backupPanel, "backup panel opens from the row").toBeVisible();

      // Copy inside the real sandboxed iframe. Either the browser
      // confirms ("Copied.") or the shell proxy took it (unconfirmed);
      // what must never happen is a claimed success that failed, so a
      // visible "Couldn't copy" is the only failing outcome.
      await backupPanel.locator('[data-testid="fm-backup-copy"]').click();
      await expect(
        backupPanel.locator('[data-testid="fm-backup-status"]'),
        "copy reports an outcome",
      ).toContainText(/Copied\.|Sent to your clipboard through Freenet/);
      await expect(
        backupPanel.locator('[data-testid="fm-backup-status"]'),
      ).not.toContainText("Couldn't copy");

      await backupPanel.locator('[data-testid="fm-backup-download"]').click();
      const proxyMessage = await page
        .waitForFunction(
          () => {
            const w = window as unknown as { __fm_proxy_download__?: unknown };
            return w.__fm_proxy_download__;
          },
          undefined,
          { timeout: 10_000 },
        )
        .then(
          (handle) =>
            handle.jsonValue() as Promise<{
              filename: string;
              mimeType: string;
              text: string;
            }>,
        );
      expect(
        proxyMessage.filename,
        "backup filename matches freenet-identity-<alias>.txt (regression for #77)",
      ).toMatch(/freenet-identity-.+\.txt/);
      expect(proxyMessage.mimeType, "backup proxied as text/plain").toBe(
        "text/plain",
      );
      expect(
        proxyMessage.text.trim(),
        "downloaded file is the one-line recovery key",
      ).toMatch(/^fmail-key-1:[1-9A-HJ-NP-Za-km-z]+$/);

      // Only the explicit confirmation marks the identity as backed up.
      await backupPanel.locator('[data-testid="fm-backup-saved"]').click();
      await expect(
        backupPanel.locator('[data-testid="fm-backup-saved-note"]'),
      ).toBeVisible();
      await appAfterReload
        .locator('[data-testid="fm-backup-modal"]')
        .getByRole("button", { name: "Close", exact: true })
        .click();
    } finally {
      stopPermissionPump();
    }
  });

  // Regression for #288: a node must hold (subscribe to) its OWN inbox.
  //
  // The bug: identity load issued a bare `ContractRequest::Subscribe` for
  // the inbox before any GET. The node rejects a Subscribe for a contract
  // it doesn't already hold ("contract WASM not cached locally"), so the
  // owner never cached its own inbox — it rendered empty and, because no
  // peer held it either, every cross-node GET returned NotFound (recipients
  // couldn't fetch the inbox at all). Fix: load via GET-with-subscribe so
  // the node fetches state AND registers as a holder/subscriber in one op.
  //
  // The signal is node-local and precedes any send, so this test only
  // creates an identity on the peer and inspects the peer log. The gate:
  //   - NEGATIVE: peer log must NOT contain a `Rejecting SUBSCRIBE … not
  //     cached locally` for bob's inbox (the exact broken symptom).
  //   - POSITIVE: bob opens his own inbox and the app never logs that the
  //     network does not have it.
  test("node holds its own inbox — no subscribe-before-get reject (#288)", async ({
    browser,
  }) => {
    const stopPeerPump = pump(PEER);
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    // New, so the node cannot hold its inbox from an earlier test.
    const alias = `holds${run}`;
    const bobCtx = await browser.newContext();
    const missing: string[] = [];
    try {
      const bobPage = await open(bobCtx, PEER_URL);
      // What the app logs, at info level, when a GET of the user's own inbox
      // is answered NotFound; the reveal-step test below waits for this line.
      bobPage.on("console", (msg) => {
        const t = msg.text();
        if (t.includes("own inbox not found on the network") && t.includes(`\`${alias}\``)) {
          missing.push(t);
        }
      });
      await createIdentity(bobPage, alias);

      // The load path must NOT bare-Subscribe before GET. On regression the
      // peer logs `Rejecting SUBSCRIBE: contract WASM not cached locally`.
      // Poll a little — load is async after the identity row appears.
      const sawReject = await (async () => {
        const deadline = Date.now() + 20_000;
        const re =
          /Rejecting SUBSCRIBE: contract WASM not cached locally|Cannot subscribe to contract .*: contract WASM\/parameters not cached locally/;
        while (Date.now() < deadline) {
          if (logHas(PEER_LOG_DIR, re)) return true;
          await new Promise((r) => setTimeout(r, 1_000));
        }
        return logHas(PEER_LOG_DIR, re);
      })();
      expect(
        sawReject,
        "peer must NOT reject a subscribe-before-get for the inbox (regression for #288)",
      ).toBe(false);

      // Bob opens his own inbox. The shell renders regardless (identity is
      // local); the gate is that no NotFound for his inbox fires — i.e. the
      // GET-with-subscribe actually resolved against a held contract.
      const bobApp = bobPage.frameLocator("iframe#app");
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${alias}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await expect(
        bobApp.locator('[data-testid="fm-compose-btn"]'),
        "bob's mailbox mounts (compose button visible)",
      ).toBeVisible({ timeout: 30_000 });

      // Allow the inbox GET round trip to settle, then assert no NotFound
      // for the inbox surfaced in the console.
      await bobPage.waitForTimeout(5_000);
      expect(missing, "the node holds bob's own inbox (regression for #288)").toEqual([]);
    } finally {
      await bobCtx.close().catch(() => {});
      stopPeerPump();
    }
  });

  // #157 / #180 regression: turning on the verified-sender bypass
  // toggle in Settings → AFT must dispatch a signed `ModifySettings`
  // delta to the inbox contract — without it the change is local-only
  // and senders keep paying the AFT cost. The bypass itself is a
  // recipient-side policy; this test exercises the ON path's wire
  // dispatch:
  //   1. Alice creates an identity, imports bob as a verified contact
  //   2. Alice opens her inbox + Settings → AFT
  //   3. Alice flicks the verified-skip toggle ON
  //   4. The webapp emits `UpdateVerifiedBypass dispatched … allow=true`
  //      (signed ModifySettings → inbox contract) and the toggle's
  //      `data-state` flips to "on"
  // Sender-side cost-avoidance (bob sends without minting + alice
  // receives) is a separate test gated on AFT cap configurability
  // (#85 / #179) — once those land, an inverted assertion can verify
  // the bypass actually frees sends through a depleted cap.
  test("verified-skip toggle dispatches ModifySettings + flips state (#157)", async ({
    browser,
    context,
  }) => {
    const stopGw = pump(GW);
    const stopPeer = pump(PEER);
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const alice = `skalice${run}`;
    const bob = `skbob${run}`;
    let bypassDispatched = false;
    try {
      const page = await open(context, BASE_URL);
      page.on("console", (m) => {
        if (
          /UpdateVerifiedBypass dispatched for `.+` allow=true \(#157\)/.test(
            m.text(),
          )
        ) {
          bypassDispatched = true;
        }
      });
      const app = page.frameLocator("iframe#app");

      // Create alice + import bob (synthetic contact card — we don't
      // need a real second peer for this test, just an entry whose VK
      // alice's settings can list as verified).
      await createIdentity(page, alice);

      // Bob, in a second browser context, only shares his address: nothing is
      // sent here, alice just needs his VK in her verified-senders set.
      const bobCtx = await browser.newContext();
      try {
        const bobPage = await open(bobCtx, PEER_URL);
        await createIdentity(bobPage, bob);
        await importContact(page, await shareOf(bobPage, bob), bob, true);
      } finally {
        await bobCtx.close().catch(() => {});
      }

      // Open alice's inbox so the Settings button is reachable.
      await app
        .locator(
          `[data-testid="fm-id-row"][data-alias="${alice}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await app.locator('[data-testid="fm-settings-btn"]').click();
      await app
        .locator('[data-testid="fm-settings-nav-item"][data-screen="aft"]')
        .click();

      // Flick the verified-skip toggle ON. The toggle's `data-state`
      // is "off" by default; after click it must flip to "on" AND the
      // webapp must dispatch a ModifySettings delta (asserted via the
      // console log marker).
      const toggle = app.locator('[data-testid="fm-aft-verified-skip-toggle"]');
      await toggle.waitFor({ timeout: 10_000 });
      await expect(toggle).toHaveAttribute("data-state", "off");
      await toggle.click();
      await expect(toggle).toHaveAttribute("data-state", "on", {
        timeout: 5_000,
      });

      await expect
        .poll(() => bypassDispatched, {
          message:
            "expected `UpdateVerifiedBypass dispatched … allow=true (#157)` " +
            "console log within 10s of toggle click — otherwise the wire " +
            "dispatch path didn't fire and the bypass is local-only",
          timeout: 10_000,
        })
        .toBe(true);
    } finally {
      stopGw();
      stopPeer();
    }
  });

  test("two tabs changing different settings keep both (compare-and-swap merge)", async ({
    browser,
  }) => {
    // Settings live in the mail delegate on the node, shared by every tab.
    // Each tab writes only the fields it changed, over compare-and-swap, so
    // a tab holding an older copy must not undo another tab's change.
    const stopPump = pump(GW);
    const ctx = await browser.newContext();
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const alias = `settab${run}`;
    const openSettingsScreen = async (
      page: import("@playwright/test").Page,
      screen: string,
    ) => {
      const app = page.frameLocator("iframe#app");
      await expect(app.locator(".brand-name").first()).toContainText(APP_NAME, {
        timeout: 60_000,
      });
      await app
        .locator(
          `[data-testid="fm-id-row"][data-alias="${alias}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await app.locator('[data-testid="fm-settings-btn"]').click();
      await app
        .locator(`[data-testid="fm-settings-nav-item"][data-screen="${screen}"]`)
        .click();
      return app;
    };
    try {
      const tabA = await open(ctx, BASE_URL);
      await createIdentity(tabA, alias);
      // Tab B loads now, so its copy of the settings predates tab A's change.
      const tabB = await ctx.newPage();
      await tabB.goto("");
      const appB = await openSettingsScreen(tabB, "appearance");
      const appA = await openSettingsScreen(tabA, "inbox");

      await appA.locator('[data-testid="fm-thread-view-select"]').selectOption("compact");
      await appB
        .locator(".fm-row-set", { hasText: "Color theme" })
        .locator("select")
        .selectOption("dark");

      // A fresh tab must see both changes. A write that replaced the whole
      // record would leave one of them missing for good.
      const tabC = await ctx.newPage();
      await expect
        .poll(
          async () => {
            await tabC.goto("");
            const inbox = await openSettingsScreen(tabC, "inbox");
            // The stored settings load just after the identities appear, so
            // give each value time to settle before reading it.
            const viewSelect = inbox.locator('[data-testid="fm-thread-view-select"]');
            await expect(viewSelect).toHaveValue("compact", { timeout: 15_000 }).catch(() => {});
            const view = await viewSelect.inputValue();
            await inbox
              .locator('[data-testid="fm-settings-nav-item"][data-screen="appearance"]')
              .click();
            const themeSelect = inbox
              .locator(".fm-row-set", { hasText: "Color theme" })
              .locator("select");
            await expect(themeSelect).toHaveValue("dark", { timeout: 15_000 }).catch(() => {});
            const theme = await themeSelect.inputValue();
            return `${view}/${theme}`;
          },
          { timeout: 90_000, intervals: [1_000] },
        )
        .toBe("compact/dark");
    } finally {
      await ctx.close().catch(() => {});
      stopPump();
    }
  });

  test("a renamed identity's draft and settings persist across reload", async ({
    browser,
  }) => {
    // Local state is stored under the identity's address, not its alias.
    // Writes made under the NEW alias after a rename must reach the same
    // identity's items and come back after a reload (a lookup by the old
    // alias failed every such write with "no identity").
    const stopPump = pump(GW);
    const ctx = await browser.newContext();
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const before = `rnold${run}`;
    const after = `rnnew${run}`;
    const subject = `renamed draft ${run}`;
    try {
      const page = await open(ctx, BASE_URL);
      await createIdentity(page, before);
      const app = page.frameLocator("iframe#app");

      // Rename.
      await app
        .locator(`[data-testid="fm-id-row"][data-alias="${before}"] [data-testid="fm-id-rename"]`)
        .click();
      await app.locator('[data-testid="fm-rename-input"]').fill(after);
      await app.locator('[data-testid="fm-rename-submit"]').click();
      await expect(
        app.locator(`[data-testid="fm-id-row"][data-alias="${after}"]`),
        "the row shows the new alias",
      ).toBeVisible({ timeout: 30_000 });

      // Under the new alias: save a draft, and change a setting.
      await app
        .locator(`[data-testid="fm-id-row"][data-alias="${after}"] [data-testid="fm-id-open"]`)
        .first()
        .click();
      await app.locator('[data-testid="fm-compose-btn"]').click();
      const sheet = app.locator('[data-testid="fm-compose-sheet"]');
      await sheet.locator('input[placeholder="alias or address"]').fill(after);
      await sheet.locator('input[placeholder="subject"]').fill(subject);
      await sheet.locator("textarea.sheet-textarea").fill("written after the rename");
      // Wait until the delegate has acknowledged the debounced autosave of
      // what is on screen before closing.
      await expect(sheet, "the draft is stored").toHaveAttribute("data-autosave", "saved", {
        timeout: 30_000,
      });
      await sheet.locator(".sheet-x").click();
      await expect(sheet).toHaveCount(0);
      await app.locator('[data-testid="fm-settings-btn"]').click();
      await app
        .locator('[data-testid="fm-settings-nav-item"][data-screen="inbox"]')
        .click();
      await app.locator('[data-testid="fm-thread-view-select"]').selectOption("compact");

      // After a reload both are still there, under the renamed identity.
      await expect
        .poll(
          async () => {
            await page.reload();
            const fresh = page.frameLocator("iframe#app");
            await expect(fresh.locator(".brand-name").first()).toContainText(APP_NAME, {
              timeout: 60_000,
            });
            await fresh
              .locator(`[data-testid="fm-id-row"][data-alias="${after}"] [data-testid="fm-id-open"]`)
              .first()
              .click({ timeout: HUB_LOAD_MS });
            // Local state loads just after the identities appear.
            await fresh.locator('[data-testid="fm-folder-drafts"]').click();
            const card = fresh.locator('[data-testid="fm-draft-card"]', { hasText: subject });
            await expect(card).toBeVisible({ timeout: 15_000 }).catch(() => {});
            const draft = (await card.count()) > 0 ? "draft" : "no-draft";
            await fresh.locator('[data-testid="fm-settings-btn"]').click();
            await fresh
              .locator('[data-testid="fm-settings-nav-item"][data-screen="inbox"]')
              .click();
            const viewSelect = fresh.locator('[data-testid="fm-thread-view-select"]');
            await expect(viewSelect).toHaveValue("compact", { timeout: 15_000 }).catch(() => {});
            return `${draft}/${await viewSelect.inputValue()}`;
          },
          { timeout: 120_000, intervals: [2_000] },
        )
        .toBe("draft/compact");
    } finally {
      await ctx.close().catch(() => {});
      stopPump();
    }
  });

  test("a draft edited just before the compose sheet closes is saved", async ({ browser }) => {
    // The autosave is debounced (500 ms) and ran in a task owned by the
    // compose sheet: closing the sheet within the debounce cancelled it,
    // so the last edit lived only in the page and was gone on reload.
    const stopPump = pump(GW);
    const ctx = await browser.newContext();
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const alias = `fl${run}`;
    const subject = `closed fast ${run}`;
    try {
      const page = await open(ctx, BASE_URL);
      await createIdentity(page, alias);
      const app = page.frameLocator("iframe#app");
      await app
        .locator(`[data-testid="fm-id-row"][data-alias="${alias}"] [data-testid="fm-id-open"]`)
        .first()
        .click();
      await app.locator('[data-testid="fm-compose-btn"]').click();
      const sheet = app.locator('[data-testid="fm-compose-sheet"]');
      await sheet.locator('input[placeholder="alias or address"]').fill(alias);
      await sheet.locator("textarea.sheet-textarea").fill("first words");
      await expect(sheet, "the first edit is stored").toHaveAttribute("data-autosave", "saved", {
        timeout: 30_000,
      });
      // The last edit, then close at once: well inside the debounce.
      await sheet.locator('input[placeholder="subject"]').fill(subject);
      await sheet.locator(".sheet-x").click();
      await expect(sheet).toHaveCount(0);
      // The close hands the edit to a task that outlives the sheet; a reload
      // before the node answers it would end that task with the page. Wait
      // for the page to say every save is answered, never for a fixed time.
      await expect(
        app.locator("html"),
        "the page says no save is still in flight",
      ).toHaveAttribute("data-pending-saves", "0", { timeout: 30_000 });

      await expect
        .poll(
          async () => {
            await page.reload();
            const fresh = page.frameLocator("iframe#app");
            await expect(fresh.locator(".brand-name").first()).toContainText(APP_NAME, {
              timeout: 60_000,
            });
            await fresh
              .locator(`[data-testid="fm-id-row"][data-alias="${alias}"] [data-testid="fm-id-open"]`)
              .first()
              .click({ timeout: HUB_LOAD_MS });
            await fresh.locator('[data-testid="fm-folder-drafts"]').click();
            const card = fresh.locator('[data-testid="fm-draft-card"]', { hasText: subject });
            await expect(card).toBeVisible({ timeout: 15_000 }).catch(() => {});
            return (await card.count()) > 0 ? "saved" : "lost";
          },
          { timeout: 120_000, intervals: [2_000] },
        )
        .toBe("saved");
    } finally {
      await ctx.close().catch(() => {});
      stopPump();
    }
  });

  test("an identity left at the reveal step gets its inboxes on the next load", async ({
    browser,
  }) => {
    // Creating an identity stores it in the mail delegate at once; its
    // inboxes are published only when the user presses Continue on the reveal
    // step. If the tab is reloaded before that, the next load lists the
    // identity and GETs its v0.2.x inbox (which contacts who still use v0.2.x
    // addresses import from), the
    // node answers NotFound (nobody holds it), and the #288 self-heal re-PUTs
    // it. The same load makes the v2 inbox. Without that, the identity would be
    // listed but nobody could write to it.
    const stopPump = pump(GW);
    const ctx = await browser.newContext();
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const alias = `reveal${run}`;
    try {
      const page = await open(ctx, BASE_URL);
      const lines: string[] = [];
      page.on("console", (msg) => lines.push(msg.text()));
      await app(page).locator('[data-testid="fm-id-create"]').click({ timeout: HUB_LOAD_MS });
      await app(page).locator('[data-testid="fm-create-alias-input"]').fill(alias);
      await app(page).locator('[data-testid="fm-create-submit"]').click();
      // The reveal step: the delegate holds the identity now.
      await expect(app(page).locator('[data-testid="fm-create-confirm"]')).toBeVisible({
        timeout: 30_000,
      });

      // Leave without pressing Continue.
      await page.reload();
      const row = app(page).locator(`[data-testid="fm-id-row"][data-alias="${alias}"]`);
      await expect(row, "the created identity is listed after the reload").toBeVisible({
        timeout: 60_000,
      });

      const logged = (from: number, ...needles: string[]) =>
        lines
          .slice(from)
          .some((t) => t.includes(`alias=\`${alias}\``) && needles.every((n) => t.includes(n)));
      await expect
        .poll(() => logged(0, "own inbox not found on the network", "self-heal"), {
          message: "the inbox was re-published on the next load",
          timeout: 180_000,
          intervals: [2_000],
        })
        .toBe(true);
      // The line above is logged as the re-PUT is SENT. Reloading before the
      // node has stored it cancels it, and the next load then (rightly)
      // self-heals again, so wait for the node to acknowledge it.
      await expect
        .poll(() => logged(0, "own inbox re-published", "self-heal stored"), {
          message: "the node acknowledged the self-heal PUT",
          timeout: 120_000,
          intervals: [1_000],
        })
        .toBe(true);
      // `settings` waits until the page says the v2 inbox is ready.
      await openIdentity(page, alias);
      await settings(page);

      // And the v0.2.x inbox is held now: a further load FINDS it (a positive
      // signal, not the mere absence of a self-heal line). Later lines are
      // read from `mark` on, so nothing logged before is discarded.
      const mark = lines.length;
      await page.reload();
      await expect(row).toBeVisible({ timeout: 60_000 });
      await expect
        .poll(() => logged(mark, "own inbox state loaded"), {
          message: "the next load found the self-healed inbox on the node",
          timeout: 120_000,
          intervals: [2_000],
        })
        .toBe(true);
      expect(
        logged(mark, "not found on the network", "self-heal"),
        "after the self-heal the inbox is found, not re-published again",
      ).toBe(false);
      // Checked last, over every line of the test: a self-heal PUT that
      // failed after the first poll passed still shows up here.
      const failed = lines.filter((t) => t.includes("re-PUT failed") && t.includes(alias));
      expect(failed, `no self-heal PUT failed: ${failed.join(" | ")}`).toEqual([]);
    } finally {
      await ctx.close().catch(() => {});
      stopPump();
    }
  });

  test("a restored identity that has no inbox anywhere gets one", async ({ browser }) => {
    // Restoring publishes nothing itself: the old inbox may hold mail, so the
    // app looks for it first (`live-node.spec.ts` proves that this mail arrives).
    // Only the node's NotFound leads to an empty inbox, through the self-heal.
    const stopPump = pump(PEER);
    const ctx = await browser.newContext();
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const alias = `none${run}`;
    // New keys each time: a repeat must not find the last run's inbox.
    const backup = JSON.parse(
      fs.readFileSync(
        path.join(__dirname, "../src/app/testdata/identity-backup-v2.json"),
        "utf8",
      ),
    );
    for (const seed of ["ml_dsa_seed", "ml_kem_seed"]) {
      backup.keys[seed] = [...randomBytes(backup.keys[seed].length)];
    }
    try {
      const page = await open(ctx, PEER_URL);
      const lines: string[] = [];
      page.on("console", (m) => lines.push(m.text()));
      await app(page).locator('[data-testid="fm-id-restore"]').click({ timeout: 90_000 });
      await app(page)
        .locator('[data-testid="fm-restore-file"]')
        .setInputFiles({
          name: "backup.json",
          mimeType: "application/json",
          buffer: Buffer.from(JSON.stringify(backup)),
        });
      await app(page).locator('[data-testid="fm-restore-alias"]').fill(alias);
      await app(page).locator('[data-testid="fm-restore-submit"]').click();
      await expect
        .poll(() => lines.some((l) => l.includes("own inbox re-published") && l.includes(alias)), {
          message: "the node stored an inbox for the identity that had none",
          timeout: 180_000,
        })
        .toBe(true);
    } finally {
      await ctx.close().catch(() => {});
      stopPump();
    }
  });

  test("the identities hub's actions do not move while the rows and the migration report load", async ({
    browser,
  }) => {
    // A press that lands while the page re-lays itself out is lost without
    // an error, so the buttons must stay where the user first sees them.
    // The page records every position each action button has had, in every
    // animation frame from the first one it is visible in.
    const stopPump = pump(GW);
    const ctx = await browser.newContext();
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const alias = `layout${run}`;
    const actions = ["fm-id-create", "fm-id-restore"];
    try {
      const page = await open(ctx, BASE_URL);
      await createIdentity(page, alias);
      await ctx.addInitScript((ids) => {
        type Box = { x: number; y: number; w: number; h: number };
        const seen: Record<string, { first: Box; last: Box }> = {};
        const sample = () => {
          for (const id of ids) {
            const el = document.querySelector(`[data-testid="${id}"]`);
            if (!el) continue;
            const r = el.getBoundingClientRect();
            const box = { x: r.left, y: r.top, w: r.width, h: r.height };
            const e = seen[id];
            if (!e) seen[id] = { first: box, last: box };
            else e.last = box;
          }
          requestAnimationFrame(sample);
        };
        requestAnimationFrame(sample);
        (window as unknown as { __actionPositions: typeof seen }).__actionPositions = seen;
      }, actions);

      await page.reload();
      const app = page.frameLocator("iframe#app");
      await expect(
        app.locator(`[data-testid="fm-id-row"][data-alias="${alias}"]`),
        "the identity's row has loaded",
      ).toBeVisible({ timeout: 60_000 });
      await expect(
        app.locator('[data-testid="fm-migration-report"]'),
        "the migration report has loaded",
      ).toBeAttached({ timeout: 60_000 });
      // Let any later layout change land before reading what was recorded.
      await page.waitForTimeout(1_000);

      const frame = await (await page.locator("iframe#app").elementHandle())!.contentFrame();
      const seen = await frame!.evaluate(
        () =>
          (window as unknown as {
            __actionPositions: Record<string, { first: Box; last: Box }>;
          }).__actionPositions,
      );
      // What matters to a user: a press aimed at the button where it was
      // first visible still lands on it once the hub has loaded. (The page's
      // own few-pixel entrance animation and the font swap move it within
      // its own bounds; the rows and the report moved it by a whole row.)
      const inside = (b: Box, px: number, py: number) =>
        px >= b.x && px <= b.x + b.w && py >= b.y && py <= b.y + b.h;
      for (const id of actions) {
        const e = seen[id];
        expect(e, `${id} was seen`).toBeDefined();
        expect(
          inside(e.last, e.first.x + e.first.w / 2, e.first.y + e.first.h / 2),
          `${id}: a press at its first position misses it now (${JSON.stringify(e)})`,
        ).toBe(true);
        expect(
          inside(e.first, e.last.x + e.last.w / 2, e.last.y + e.last.h / 2),
          `${id}: it moved away from where it was first seen (${JSON.stringify(e)})`,
        ).toBe(true);
      }
    } finally {
      await ctx.close().catch(() => {});
      stopPump();
    }
  });

  // Mail across a reload. Each test sends between two identities of its own.
  // A node holds 16 identities, and the gateway has 14 after a whole run.

  test("sent mail stays in Sent, not Drafts, across a reload (#286, #204)", async ({
    browser,
  }) => {
    test.setTimeout(MAIL_TEST_MS);
    const stopGw = pump(GW);
    const stopPeer = pump(PEER);
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const alice = `sna${run}`;
    const bob = `snb${run}`;
    const subject = `stays sent ${run}`;
    const broken: string[] = [];
    try {
      const alicePage = await open(aliceCtx, BASE_URL);
      alicePage.on("pageerror", (e) => broken.push(e.message));
      alicePage.on("console", (m) => {
        if (/PANIC|unknown contract key/.test(m.text())) broken.push(m.text());
      });
      const bobPage = await open(bobCtx, PEER_URL);
      await createIdentity(alicePage, alice);
      await createIdentity(bobPage, bob);
      await importContact(alicePage, await shareOf(bobPage, bob), bob, true);

      // #204: writing to a saved contact makes the page follow his inbox, so
      // the node may tell it of the change her mail makes there. That must not
      // upset a reloaded page. (Nothing here shows that the node did tell it.)
      await reloadSaved(alicePage);
      await openIdentity(alicePage, alice);
      await expect(await send(alicePage, bob, subject)).toHaveAttribute("data-delivered", "true");
      await openIdentity(bobPage, bob);
      await accepts(bobPage, subject);
      await sees(bobPage, subject);

      const a = app(alicePage);
      const isSentOnly = async (when: string) => {
        await openFolder(alicePage, "sent");
        await expect(
          a.locator(tid(TID.fmSentCard), { hasText: subject }),
          `in Sent ${when}`,
        ).toBeVisible({ timeout: 60_000 });
        await openFolder(alicePage, "drafts");
        await expect(a.locator(tid(TID.fmDraftCard)), `not in Drafts ${when}`).toHaveCount(0);
      };
      await isSentOnly("before the reload");
      await reloadSaved(alicePage);
      await openIdentity(alicePage, alice);
      await isSentOnly("after the reload");
      expect(broken, "no panic, and no update the page cannot place").toEqual([]);
    } finally {
      await aliceCtx.close().catch(() => {});
      await bobCtx.close().catch(() => {});
      stopGw();
      stopPeer();
    }
  });

  test("read, archived and deleted mail stays so across a reload, and Reply finds a renamed sender (#113, #286, #289)", async ({
    browser,
  }) => {
    test.setTimeout(MAIL_TEST_MS);
    const stopGw = pump(GW);
    const stopPeer = pump(PEER);
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    // Bob's requests to his node go through here, so the test can hold them.
    let holding = false;
    const held: (() => void)[] = [];
    await bobCtx.routeWebSocket(/\/v1\/contract\/command/, (ws) => {
      const server = ws.connectToServer();
      ws.onMessage((message) => {
        if (holding) held.push(() => server.send(message));
        else server.send(message);
      });
    });
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const alice = `rda${run}`;
    const bob = `rdb${run}`;
    // What Bob calls Alice, who signs her mail with `alice`.
    const pal = `pal${run}`;
    const read = `read me ${run}`;
    const archived = `archive me ${run}`;
    const deleted = `delete me ${run}`;
    try {
      const alicePage = await open(aliceCtx, BASE_URL);
      const bobPage = await open(bobCtx, PEER_URL);
      await createIdentity(alicePage, alice);
      await createIdentity(bobPage, bob);
      await importContact(alicePage, await shareOf(bobPage, bob), bob, true);
      await openIdentity(alicePage, alice);
      for (const subject of [read, archived, deleted]) {
        await expect(await send(alicePage, bob, subject)).toHaveAttribute(
          "data-delivered",
          "true",
        );
      }

      // Accepting a sender takes all of their mail that waits, so let it all
      // arrive first.
      const b = app(bobPage);
      await openIdentity(bobPage, bob);
      await settings(bobPage);
      await expect(b.locator(tid(TID.fmV2QueueRow)), "all three wait in the queue").toHaveCount(3, {
        timeout: 180_000,
      });
      await accepts(bobPage, read, false, pal);
      for (const subject of [read, archived, deleted]) await sees(bobPage, subject);

      await expect(listed(bobPage, read), "unread until opened").toHaveClass(/\bunread\b/);
      await openMessage(bobPage, read);
      await expect(listed(bobPage, read), "read once opened").not.toHaveClass(/\bunread\b/);

      await (await openMessage(bobPage, archived)).locator(tid(TID.fmArchive)).click();
      await expect(b.getByText("Archived", { exact: true })).toBeVisible({ timeout: 30_000 });

      // A delete is not reported done before the node has it: a reload in
      // that window brings the message back.
      const toDelete = await openMessage(bobPage, deleted);
      // Opening it saves its read mark: only the delete may be held below.
      await saved(bobPage);
      holding = true;
      await toDelete.locator(tid(TID.fmDelete)).click();
      await expect(listed(bobPage, deleted)).toHaveCount(0);
      await expect(b.locator("html"), "the delete is in flight").not.toHaveAttribute(
        "data-pending-saves",
        "0",
      );
      await expect
        .poll(() => held.length, { message: "the delete was sent and is held" })
        .toBeGreaterThan(0);
      expect(await b.getByText("Deleted", { exact: true }).count(), "not reported yet").toBe(0);
      holding = false;
      for (const pass of held.splice(0)) pass();
      await expect(b.getByText("Deleted", { exact: true })).toBeVisible({ timeout: 30_000 });

      await reloadSaved(bobPage);
      await openIdentity(bobPage, bob);
      // Rows show as they load. The node's own count of the mail it holds
      // says when all are in, and that no copy of the other two is left.
      await sees(bobPage, read);
      await expect(b.locator(tid(TID.fmList)), "the node holds one message").toHaveAttribute(
        "data-v2-stored",
        "1",
        { timeout: 60_000 },
      );
      // The read marks and the archive load after the mail: until then, mail
      // that was opened shows as unread.
      await expect(listed(bobPage, read), "still read").not.toHaveClass(/\bunread\b/, {
        timeout: 60_000,
      });
      await expect(listed(bobPage, archived), "still out of the inbox").toHaveCount(0);
      await expect(listed(bobPage, deleted), "still deleted").toHaveCount(0);
      await openFolder(bobPage, "archive");
      const cards = b.locator(tid(TID.fmArchiveCard));
      await expect(cards.filter({ hasText: archived }), "still in Archive").toBeVisible();
      await expect(cards, "and nothing else is").toHaveCount(1);

      // #289: Reply addresses her by Bob's name for her, not by her own.
      await openFolder(bobPage, "inbox");
      await (await openMessage(bobPage, read)).locator(tid(TID.fmReply)).click();
      const sheet = b.locator(tid(TID.fmComposeSheet));
      await expect(sheet.locator('input[placeholder="alias or address"]')).toHaveValue(pal);
      await sheet.locator("textarea.sheet-textarea").fill("found you");
      await expect(await clickSend(bobPage)).toHaveText(new RegExp(`^Delivered to ${pal}\\.`));
      await sees(alicePage, `Re: ${read}`);
    } finally {
      await aliceCtx.close().catch(() => {});
      await bobCtx.close().catch(() => {});
      stopGw();
      stopPeer();
    }
  });

  test("an identity made again under a deleted one's name shows none of its mail (#5)", async ({
    browser,
  }) => {
    test.setTimeout(MAIL_TEST_MS);
    const stopPeer = pump(PEER);
    const ctx = await browser.newContext();
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const writer = `rgw${run}`;
    const again = `rga${run}`;
    const before = `for the first ${run}`;
    const after = `for the second ${run}`;
    try {
      const page = await open(ctx, PEER_URL);
      const a = app(page);
      await createIdentity(page, writer);
      await createIdentity(page, again);

      // The first one has mail it opened, and mail it sent.
      await openIdentity(page, writer);
      await expect(await send(page, again, before)).toHaveAttribute("data-delivered", "true");
      await openIdentity(page, again);
      const firstAddress = await addressOf(page);
      await accepts(page, before);
      await sees(page, before);
      await openMessage(page, before);
      await expect(await send(page, writer, `from the first ${run}`)).toHaveAttribute(
        "data-delivered",
        "true",
      );
      await openFolder(page, "sent");
      await expect(a.locator(tid(TID.fmSentCard))).toHaveCount(1);

      await toIdentities(page);
      const row = a.locator(`${tid(TID.fmIdRow)}[data-alias="${again}"]`);
      await row.locator(tid(TID.fmIdDelete)).click();
      await a.locator(tid(TID.fmDeleteConfirmInput)).fill(again);
      await a.locator(tid(TID.fmDeleteConfirmSubmit)).click();
      await expect(row, "the first is deleted").toHaveCount(0, { timeout: 60_000 });
      await createIdentity(page, again);

      // New mail to the name reaches the second, which shows that and no more.
      await openIdentity(page, writer);
      await expect(await send(page, again, after)).toHaveAttribute("data-delivered", "true");
      await openIdentity(page, again);
      expect(await addressOf(page), "a new address").not.toBe(firstAddress);
      await accepts(page, after);
      const showsOnlyItsOwn = async (when: string) => {
        await sees(page, after);
        await expect(a.locator(tid(TID.fmList)), `${when}: the node holds one`).toHaveAttribute(
          "data-v2-stored",
          "1",
          { timeout: 60_000 },
        );
        await expect(a.locator(tid(TID.fmThreadGroup)), `${when}: one row`).toHaveCount(1);
        await openFolder(page, "sent");
        await expect(a.locator(tid(TID.fmSentCard)), `${when}: nothing sent`).toHaveCount(0);
      };
      await showsOnlyItsOwn("at once");
      await openFolder(page, "inbox");
      await openMessage(page, after);
      await reloadSaved(page);
      await openIdentity(page, again);
      // The read marks load together with Sent, which is empty until then.
      await sees(page, after);
      await expect(listed(page, after), "what is kept has loaded").not.toHaveClass(/\bunread\b/, {
        timeout: 60_000,
      });
      await showsOnlyItsOwn("after a reload");
    } finally {
      await ctx.close().catch(() => {});
      stopPeer();
    }
  });
});
