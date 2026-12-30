import { test, expect } from "@playwright/test";
import { APP_NAME } from "./app-name";
import {
  app,
  attachEvidence,
  BASE_URL,
  CONTRACT_ID,
  createIdentity,
  GW,
  open,
  openIdentity,
  PEER,
  PEER_URL,
  pump,
  recordEvidence,
  send,
  settings,
} from "./live-harness";

// What the app keeps on a real node, whichever way it sends: identities,
// drafts, settings and contacts across reloads and tabs. Run by
// `cargo make test-e2e-inbox-v2`, whose build sends as a release does, so these
// go on running once the UI embeds a frozen release delegate, which
// `live-node.spec.ts` (the v0.2.x way) cannot.
//
// The nodes are shared with `inbox-v2-live.spec.ts`, so identities from other
// tests are listed too: every test makes its own under a name of its own.

// A second attempt would meet what the first one left on the node.
test.describe.configure({ retries: 0 });

type Box = { x: number; y: number; w: number; h: number };

test.describe("Live node state", () => {
  test.skip(!CONTRACT_ID, "needs `cargo make test-e2e-inbox-v2`");

  test.beforeEach(async ({ browser, context }, testInfo) => {
    test.skip(testInfo.project.name !== "chromium", "runs on chromium only");
    await recordEvidence(browser, context);
  });

  test.afterEach(async ({ browser }, testInfo) => {
    await attachEvidence(browser, testInfo);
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
              .click();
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
              .click();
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
    // identity and GETs its v0.2.x inbox (the one "Share address" gives), the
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
      await app(page).locator('[data-testid="fm-id-create"]').click();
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

  test("a shared address imports on another node, survives a reload and takes mail", async ({
    browser,
  }) => {
    // "Share address" gives the identity's v0.2.x inbox, and importing it reads
    // the keys from that inbox across the network. Mail to the contact then
    // goes to the v2 inbox those keys give.
    const stopGw = pump(GW);
    const stopPeer = pump(PEER);
    const gwCtx = await browser.newContext();
    const peerCtx = await browser.newContext();
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const alice = `shalice${run}`;
    const bob = `shbob${run}`;
    try {
      const gw = await open(gwCtx, BASE_URL);
      const peer = await open(peerCtx, PEER_URL);
      await createIdentity(gw, alice);
      await createIdentity(peer, bob);

      await app(peer)
        .locator(`[data-testid="fm-id-row"][data-alias="${bob}"] [data-testid="fm-id-share"]`)
        .click();
      const share = app(peer).locator('[data-testid="fm-share-modal"]');
      await share.waitFor({ timeout: 5_000 });
      const card = (await share.getAttribute("data-share-text")) ?? "";
      expect(card, "the share text holds the inbox address").toMatch(
        /^[1-9A-HJ-NP-Za-km-z]{43,44}\nverify: /,
      );
      await share.locator(".modal-x").click();

      await app(gw).locator('[data-testid="fm-contact-import"]').click();
      await app(gw).locator('[data-testid="fm-import-contact-modal"] textarea').fill(card);
      await app(gw).locator('input[placeholder="e.g. Alice (work)"]').fill(bob);
      // Shown once the recipient's inbox has been read from the network.
      const verify = app(gw).locator('[data-testid="fm-verify-check"]');
      await verify.waitFor({ timeout: 60_000 });
      await verify.click();
      await app(gw).locator('[data-testid="fm-import-submit"]').click();
      const row = app(gw).locator(`[data-testid="contact-row"][data-alias="${bob}"]`);
      await expect(row, "the contact is listed").toBeVisible({ timeout: 30_000 });
      await expect(
        app(gw).locator("html"),
        "the page says no save is still in flight",
      ).toHaveAttribute("data-pending-saves", "0", { timeout: 30_000 });

      await gw.reload();
      await expect(row, "the contact is still listed after a reload").toBeVisible({
        timeout: 60_000,
      });
      await openIdentity(gw, alice);
      const outcome = await send(gw, bob, `to a shared address ${run}`);
      await expect(outcome).toHaveAttribute("data-delivered", "true");
    } finally {
      stopGw();
      stopPeer();
      await gwCtx.close().catch(() => {});
      await peerCtx.close().catch(() => {});
    }
  });
});
