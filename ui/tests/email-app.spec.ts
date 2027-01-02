import * as fs from "node:fs";
import * as path from "node:path";
import { test, expect, Page } from "@playwright/test";
import { APP_NAME } from "./app-name";

// Helper: wait for the WASM app to fully render.
// In example-data mode the app skips the login view and lands on
// the identity list (two pre-seeded identities: address1, address2).
// Firefox takes significantly longer to initialize the RSA keygen
// for the mock identities, so we give it a generous 60s ceiling.
async function waitForApp(page: Page) {
  // Pre-login screens render the redesigned topbar; post-login mounts
  // the .fm-app shell. Either is enough to know the WASM finished
  // booting.
  await page
    .locator('.brand-name, [data-testid="fm-app"]')
    .first()
    .waitFor({ timeout: 60_000 });
  await expect(page.locator(".brand-name").first()).toContainText(APP_NAME);
}

// Opens the off-canvas sidebar drawer when running on a mobile viewport
// (<=768px). On desktop the hamburger is display:none, so this is a no-op.
// The drawer auto-closes when a nav item is tapped, so call this before
// EACH sidebar interaction.
async function openNav(page: Page) {
  const burger = page.locator('[data-testid="fm-hamburger"]');
  if (await burger.isVisible().catch(() => false)) {
    await burger.click();
    // wait for the drawer to be on-screen (sidebar transform settled)
    await page
      .locator('[data-testid="fm-compose-btn"]')
      .waitFor({ state: "visible" });
  }
}

// Helper: select an identity by clicking its row's "Open inbox"
// button. Identity rows are now structural (id-row), so clicking the
// alias text alone no longer logs in.
async function selectIdentity(page: Page, alias: string) {
  await page
    .locator(`[data-testid="fm-id-row"][data-alias="${alias}"] [data-testid="fm-id-open"]`)
    .click();
  await page.locator('[data-testid="fm-app"]').waitFor({ timeout: 10_000 });
  await expect(page.locator(".list-title")).toContainText("Inbox", {
    timeout: 10_000,
  });
}

// Helper: click the redesigned sidebar logout.
async function logout(page: Page) {
  await openNav(page);
  await page.locator('[data-testid="fm-logout"]').click();
}

// Helper: open the compose sheet via the sidebar's "New message" button.
async function openCompose(page: Page) {
  await openNav(page);
  await page.locator('[data-testid="fm-compose-btn"]').click();
  await page
    .locator('[data-testid="fm-compose-sheet"]')
    .waitFor({ timeout: 5_000 });
}

// Helper: fill compose form fields. Inputs are real `<input>` /
// `<textarea>` elements in the redesign — no contenteditable cells.
async function fillCompose(
  page: Page,
  to: string,
  subject: string,
  body: string,
) {
  const sheet = page.locator('[data-testid="fm-compose-sheet"]');
  await sheet.locator('input[placeholder="alias or address"]').fill(to);
  await sheet.locator('input[placeholder="subject"]').fill(subject);
  await sheet.locator("textarea.sheet-textarea").fill(body);
}

async function clickSend(page: Page) {
  await page.locator('[data-testid="fm-send"]').click();
}

// Helper: accept the sender of the message `subject`, which waits in the active
// identity's new-contacts queue. A first message goes there, one from another
// of your own identities included; after this their mail goes to the inbox.
async function acceptNewContact(page: Page, subject: string) {
  await page.locator('[data-testid="fm-settings-btn"]').click();
  await page.locator('[data-testid="fm-settings-shell"]').waitFor({ timeout: 5_000 });
  await page
    .locator('[data-testid="fm-settings-nav-item"][data-screen="address"]')
    .click();
  const row = page.locator('[data-testid="fm-v2-queue-row"]', { hasText: subject });
  await row.locator('[data-testid="fm-v2-queue-accept"]').click({ timeout: 30_000 });
  await row.locator('[data-testid="fm-v2-queue-confirm"]').click();
  await expect(row).toHaveCount(0, { timeout: 30_000 });
  await page.locator('[data-testid="fm-settings-back"]').click();
}

// ─── Tests ─────────────────────────────────────────────────────────────────

test.describe("Identity list", () => {
  test("renders with mock identities and create link", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);

    // Both mock identities should be listed as id-rows.
    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="address1"]'),
    ).toBeVisible();
    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="address2"]'),
    ).toBeVisible();

    // "+ Create new identity" affordance should be present.
    await expect(page.locator('[data-testid="fm-id-create"]')).toBeVisible();
  });
});

test.describe("Inbox view", () => {
  test("shows redesigned shell after selecting identity", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    // Folder nav is visible with all four folders (open the off-canvas drawer on mobile).
    await openNav(page);
    await expect(page.locator('[data-testid="fm-folder-inbox"]')).toBeVisible();
    await expect(page.locator('[data-testid="fm-folder-sent"]')).toBeVisible();
    await expect(page.locator('[data-testid="fm-folder-drafts"]')).toBeVisible();
    await expect(
      page.locator('[data-testid="fm-folder-archive"]'),
    ).toBeVisible();
    const burger = page.locator('[data-testid="fm-hamburger"]');
    if ((await burger.isVisible().catch(() => false)) && (await burger.getAttribute("aria-expanded")) === "true") {
      await page.keyboard.press("Escape");
      await expect(burger).toHaveAttribute("aria-expanded", "false");
    }

    // Topbar search is present.
    await expect(page.locator('[data-testid="fm-search"]')).toBeVisible();

    // Example emails for address1 (UserId 0) appear as message cards.
    await expect(page.getByText("Ian's Other Account")).toBeVisible();
    await expect(page.getByText("Lunch tomorrow?")).toBeVisible();
    await expect(page.getByText("Your weekly digest")).toBeVisible();
  });

  test("opens a conversation and shows the threaded detail", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    // #270: inbox rows are now thread GROUPS, and the accessor id is the
    // thread root_id (ui/src/app.rs ~2602). accessor-0 is the seeded
    // "Lunch tomorrow?" conversation (ids 0/1/2), not a single message.
    await page.locator("#email-inbox-accessor-0").click();

    // Opening shows the threaded detail container (ThreadDetail), not the
    // single-message OpenMessage panel.
    const container = page.locator('[data-testid="fm-thread-container"]');
    await container.waitFor({ state: "attached", timeout: 10_000 });
    // Header subject carries the conversation subject.
    await expect(container.locator(".ft-subj")).toContainText("Lunch tomorrow?");
    // All three members render as thread rows.
    await expect(
      container.locator('[data-testid="fm-thread-row"]'),
    ).toHaveCount(3);
    // Default Nested view expands the leaf (newest, id=2) so its body shows.
    await expect(container).toContainText("Perfect, see you there!");

    // Per-message affordances are present on the rows (Reply + Archive +
    // Delete restored onto every thread row in #270 BLOCKER-1). The footer
    // also carries a conversation-level Reply, so assert "at least one".
    const leafRow = container.locator(
      '[data-testid="fm-thread-row"][data-msg-id="2"]',
    );
    await expect(leafRow.locator('[data-testid="fm-reply"]')).toHaveCount(1);
    await expect(leafRow.locator('[data-testid="fm-archive"]')).toHaveCount(1);
    await expect(leafRow.locator('[data-testid="fm-delete"]')).toHaveCount(1);
  });

  test("non-inbox folders show empty state", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    await openNav(page);
    await page.locator('[data-testid="fm-folder-sent"]').click();
    // 47b changed the empty Sent detail-panel hint to "Select a sent message"
    // because Sent now backs a real list. The list-col still says "Sent is
    // empty"; the detail-col prompt for the empty selection is what we
    // assert against here.
    await expect(page.locator(".empty-hint")).toContainText("Select a sent message");

    await openNav(page);
    await page.locator('[data-testid="fm-folder-drafts"]').click();
    await expect(page.locator(".empty-hint")).toContainText(
      "Drafts is empty",
    );

    await openNav(page);
    await page.locator('[data-testid="fm-folder-archive"]').click();
    // 47c: Archive backs a real list; empty detail prompt mirrors Sent.
    await expect(page.locator(".empty-hint")).toContainText(
      "Select an archived message",
    );
  });
});

test.describe("Quarantine folder", () => {
  // Helper: open Settings → Inbox and flip the quarantine toggle.
  async function toggleQuarantine(page: Page) {
    await page.locator('[data-testid="fm-settings-btn"]').click();
    await page
      .locator('[data-testid="fm-settings-shell"]')
      .waitFor({ timeout: 5_000 });
    await page.locator('[data-testid="fm-settings-nav-item"][data-screen="inbox"]').click();
    // The quarantine row owns the only "unknown keys" label on this screen.
    const row = page
      .locator(".fm-row-set", { hasText: "Hold messages with unknown keys" });
    await row.locator('[role="switch"]').click();
    // Back out to the mailbox.
    await page.locator('[data-testid="fm-settings-back"]').click();
    await page.locator('[data-testid="fm-app"]').waitFor({ timeout: 5_000 });
  }

  test("hidden until enabled, then diverts unknown senders with a badge", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    // Off by default: no Quarantine folder in the sidebar, and the example
    // (unknown-sender) messages all live in the Inbox.
    await expect(
      page.locator('[data-testid="fm-folder-quarantine"]'),
    ).toHaveCount(0);
    await expect(page.getByText("Lunch tomorrow?")).toBeVisible();

    await toggleQuarantine(page);

    // Quarantine folder now appears with a count badge = the UNREAD count over
    // unverified rows (folder_count, ui/src/app.rs ~1881). The #270 seed has 5
    // messages, all unsigned/unknown, of which 2 are unread (id=2 "Perfect, see
    // you there!" and id=3 "Welcome to the offline preview"); the rest are
    // pre-read. So the badge is "2".
    await openNav(page);
    const quarantineBtn = page.locator('[data-testid="fm-folder-quarantine"]');
    await expect(quarantineBtn).toBeVisible();
    await expect(quarantineBtn.locator(".count")).toHaveText("2");

    // Inbox is now empty — every example sender is unknown.
    await page.locator('[data-testid="fm-folder-inbox"]').click();
    await expect(page.getByText("Lunch tomorrow?")).toHaveCount(0);

    // The diverted rows render in Quarantine. #270 unified the inbox/quarantine
    // list onto the grouped `fm-thread-group` row (the old `fm-quarantine-card`
    // testid is now only carried as the `data-msg-card-testid` ATTRIBUTE, not a
    // real testid). The 5 unverified messages group into 3 rows: the seeded
    // "Lunch tomorrow?" conversation + the 2 standalone messages.
    await openNav(page);
    await quarantineBtn.click();
    const rows = page.locator('[data-testid="fm-thread-group"]');
    await expect(rows).toHaveCount(3);
    // The rows carry the quarantine card testid as an attribute marker.
    await expect(
      page.locator(
        '[data-testid="fm-thread-group"][data-msg-card-testid="fm-quarantine-card"]',
      ),
    ).toHaveCount(3);
    await expect(page.getByText("Lunch tomorrow?")).toBeVisible();
    // Each quarantined row shows the `unverified` badge.
    await expect(rows.first().locator(".badge")).toContainText("unverified");
  });
});

test.describe("Compose and logout", () => {
  test("compose sheet renders and log out returns to identity list", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    await openCompose(page);

    // Sheet shows the redesigned compose form.
    const sheet = page.locator('[data-testid="fm-compose-sheet"]');
    await expect(sheet.locator(".sheet-title")).toContainText("New message");
    await expect(sheet.getByText("From")).toBeVisible();
    await expect(sheet.getByText("address1")).toBeVisible();
    await expect(sheet.getByText("To", { exact: true })).toBeVisible();
    await expect(sheet.getByText("Re", { exact: true })).toBeVisible();
    await expect(page.locator('[data-testid="fm-send"]')).toBeVisible();

    // Discard the sheet, then log out.
    await sheet.locator(".sheet-x").click();
    await expect(sheet).toHaveCount(0);
    await logout(page);

    // Back at identity list. Mobile viewports squeeze the alias text
    // off-screen inside `.id-name` (overflow: hidden in the redesigned
    // CSS), so assert the structural id-row testids instead — the row
    // is mounted whether or not its label is laid out within the
    // viewport.
    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="address1"]'),
    ).toHaveCount(1);
    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="address2"]'),
    ).toHaveCount(1);
    await expect(page.locator('[data-testid="fm-id-create"]')).toBeVisible();
  });
});

// Regression: send button → navigate-back-to-inbox path.
//
// PR #38 (freenet/mail) discovered that the send-message future was
// silently cancelled on real-node deployments because Dioxus's `spawn`
// is component-scoped — `at_new_msg()` unmounts NewMessageWindow
// before the future polls, killing the task. The fix was to switch to
// `spawn_forever`. We can't observe the AFT/network side here (offline
// mode), but we CAN regression-test the user-visible symptom that
// led to discovery: clicking Send should leave the compose view and
// land back on the inbox view, not silently no-op.
test.describe("Send returns to inbox view (regression: spawn_forever)", () => {
  test("clicking Send dismisses the compose sheet", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");
    await openCompose(page);

    await fillCompose(page, "address2", "regression check", "body");
    await clickSend(page);

    // After send, the compose sheet must disappear — proving the
    // event handler ran the spawn AND the navigation, not just paused.
    await expect(
      page.locator('[data-testid="fm-compose-sheet"]'),
    ).toHaveCount(0, { timeout: 5_000 });
  });
});

// ─── #290 'Sent' toast must auto-dismiss ─────────────────────────────────────
//
// Ivvor (2026-06-01): "the 'Sent' bubbles that pop up when you send a message
// don't disappear on their own." Root cause: in compose's send handler
// (app.rs ~4857) the ordering is navigate_away → push_toast("Sent"). The
// TTL auto-dismiss timer in toast.rs::push_toast is started with `spawn()`,
// which is COMPONENT-SCOPED — it is cancelled when the spawning component
// unmounts. Because navigate_away unmounts the compose sheet first, the
// success toast's 2.2s TTL future is cancelled the instant it's created, so
// the toast never auto-dismisses. (See memory dioxus_spawn_vs_spawn_forever:
// a handler that also navigates must use spawn_forever / a navigation-stable
// scope for the timer.)
//
// #290 FIXED: toast.rs::push_toast now starts the TTL timer with
// dioxus_core::spawn_forever, so it survives the compose sheet unmounting on
// navigate-away. This guards the fix — it fails if the timer is ever re-tied to
// a component scope. The toast is now the one that reports the outcome
// ("Delivered to ..."), once the inbox has been read back.
test.describe("'Sent' toast auto-dismisses after send (#290)", () => {
  test("the success toast disappears on its own after its TTL", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");
    await openCompose(page);

    // Own-identity send (address1 → address2 are both seeded identities) so
    // verification is bypassed and the green "Delivered" toast fires.
    await fillCompose(page, "address2", "toast dismiss check", "body");
    await clickSend(page);

    const toast = page
      .locator('[data-testid="fm-toast"]')
      .filter({ hasText: "Delivered to address2" });

    // The toast appears on send.
    await expect(toast, "the success toast shows after send (#290)").toBeVisible({
      timeout: 30_000,
    });

    // Success TTL is 2.2s (toast.rs::ttl_ms). Give a generous margin: if the
    // auto-dismiss timer survived navigation, the toast is gone well within
    // 6s. If it was cancelled on unmount (the bug), it sticks indefinitely.
    await expect(
      toast,
      "the success toast must auto-dismiss after its TTL (#290)",
    ).toHaveCount(0, { timeout: 6_000 });
  });
});

// Regression: identity persists across page reload.
//
// PR #37 (freenet/mail) restored runtime wiring (INBOX_TO_ID +
// AFT-record subscriptions + AFT-gen delegate) on identity reload.
// In offline (example-data) mode there are no real contracts, but
// the identity-list / login-screen restore path must still work:
// after a reload, the previously-seeded identities must be visible
// without the user having to re-create them.
test.describe("Identity list survives reload (regression: #36)", () => {
  test("address1 + address2 are visible again after page reload", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    // Mobile viewport: alias text inside `.id-name` is overflow:hidden
    // and reports `hidden` to Playwright. Assert the structural row
    // testids instead — that's what survives reload either way.
    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="address1"]'),
    ).toHaveCount(1);
    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="address2"]'),
    ).toHaveCount(1);

    await page.reload();
    await waitForApp(page);

    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="address1"]'),
    ).toHaveCount(1);
    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="address2"]'),
    ).toHaveCount(1);
  });
});

test.describe("Multi-turn cross-inbox messaging", () => {
  test("address1 sends to address2, address2 replies, both see messages", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    // ── Turn 1: address1 → address2 ────────────────────────────────────

    await selectIdentity(page, "address1");
    await openCompose(page);
    await fillCompose(
      page,
      "address2",
      "Hello from address1",
      "This is the body of the first message.",
    );
    await clickSend(page);
    await expect(
      page.locator('[data-testid="fm-compose-sheet"]'),
    ).toHaveCount(0, { timeout: 5_000 });

    // Log out.
    await logout(page);
    await expect(page.locator('[data-testid="fm-id-create"]')).toBeVisible();

    // ── Turn 2: address2 receives and replies ──────────────────────────

    await selectIdentity(page, "address2");

    // address2's default mock messages.
    await expect(page.getByText("Ian Clarke")).toBeVisible();
    await expect(page.getByText("Re: design review")).toBeVisible();

    // The message from address1 should now appear, once they are accepted.
    await acceptNewContact(page, "Hello from address1");
    await expect(page.getByText("Hello from address1")).toBeVisible();

    // Reply: address2 → address1. (We skip opening the received message
    // here — going straight to compose is equivalent for testing message
    // delivery, not navigation state.)
    await openCompose(page);
    await fillCompose(
      page,
      "address1",
      "Reply from address2",
      "Got your message, here is my reply.",
    );
    await clickSend(page);
    await expect(
      page.locator('[data-testid="fm-compose-sheet"]'),
    ).toHaveCount(0, { timeout: 5_000 });

    // Log out.
    await logout(page);
    await expect(page.locator('[data-testid="fm-id-create"]')).toBeVisible();

    // ── Turn 3: address1 sees the reply ────────────────────────────────

    await selectIdentity(page, "address1");

    // Original mock messages should still be there.
    await expect(page.getByText("Ian's Other Account")).toBeVisible();

    // The reply from address2 should now appear.
    await expect(page.getByText("Reply from address2")).toBeVisible();

    // Open it and verify content. The fresh reply has no thread_id, so it is a
    // standalone single-message conversation (#270): clicking the row opens the
    // threaded detail with one message. Subject lands in `.ft-subj`; the body
    // is the (default-expanded, sole-leaf) `.ft-body-text`.
    await page.getByText("Reply from address2").click();
    const container = page.locator('[data-testid="fm-thread-container"]');
    await container.waitFor({ state: "attached", timeout: 10_000 });
    await expect(container.locator(".ft-subj")).toContainText(
      "Reply from address2",
    );
    await expect(
      container.locator('[data-testid="fm-thread-row"]'),
    ).toHaveCount(1);
    await expect(container).toContainText("Got your message, here is my reply.");
  });
});

// ── Cross-identity back-and-forth THREADS on the receiving side (#270) ───────
//
// The existing "Multi-turn cross-inbox messaging" test above sends both turns
// via a FRESH compose (fillCompose), which mints a NEW thread_id per message —
// so those two messages do NOT thread (the test itself documents that at the
// bottom: "The fresh reply has no thread_id, so it is a standalone … ").
//
// This test exercises a genuine 2-user exchange that DOES thread, by driving
// the replies through the per-message Reply button (which carries the parent's
// thread_id forward via thread_reply_prefill in ui/src/app.rs). The mail goes
// through the page's model of the v2 inboxes, with its thread_id, in_reply_to
// and quoted_excerpt.
//
// Why we assert on the RECEIVING side only: a sent message is stashed solely to
// the Sent folder and never folded into the sender's own inbox Vec, which is
// the only input to group_into_threads (#270 sent↔received data-model gap). A
// back-and-forth therefore always splits one half into each party's inbox. To
// get TWO messages sharing a thread_id into a SINGLE inbox we bounce three hops
// (a1→a2, a2→a1, a1→a2): address2's inbox then holds turns 1 and 3, both on the
// same thread_id, which group_into_threads folds into one conversation.
test.describe("Cross-identity threaded back-and-forth (#270)", () => {
  // Open the thread group whose row carries `subjectText`, then wait for the
  // threaded detail container (attached, not visible — mobile collapses the
  // detail-col to zero width; see threads.spec.ts openSeededThread note).
  async function openThreadGroup(page: Page, subjectText: string) {
    await page
      .locator('[data-testid="fm-thread-group"]')
      .filter({ hasText: subjectText })
      .first()
      .click();
    await page
      .locator('[data-testid="fm-thread-container"]')
      .waitFor({ state: "attached", timeout: 10_000 });
  }

  // Reply to the newest message in the currently-open thread via its per-row
  // Reply button, then fill + send. dispatchEvent fires the synthetic click so
  // a zero-size detail-col on the mobile profile can't swallow it (mirrors the
  // reply test in threads.spec.ts). The Reply control carries the parent's
  // thread_id forward, so the outgoing message stays in the conversation.
  async function replyInOpenThread(page: Page, body: string) {
    const container = page.locator('[data-testid="fm-thread-container"]');
    await container
      .locator('[data-testid="fm-reply"]')
      .last()
      .dispatchEvent("click");
    const sheet = page.locator('[data-testid="fm-compose-sheet"]');
    await sheet.waitFor({ timeout: 5_000 });
    await sheet.locator("textarea.sheet-textarea").fill(body);
    await clickSend(page);
    await expect(sheet).toHaveCount(0, { timeout: 5_000 });
  }

  test("cross-identity Reply continues the conversation thread (not a new top-level message)", async ({
    page,
  }) => {
    // What this proves end-to-end across two identities:
    //   - address1 opens a thread and replies to address2 via the per-row
    //     Reply button (carries the parent thread_id forward), NOT a fresh
    //     compose (which mints a new thread_id);
    //   - the reply arrives in address2's inbox under the SAME conversation
    //     subject and renders as one thread-group row — i.e. the reply
    //     threads with what address2 already has, rather than spawning an
    //     unrelated entry;
    //   - the reply body carries no legacy "> " quote text (#270 dropped the
    //     text-prefix hack in favour of the structured quote chip).
    //
    // Not asserted here: a sender's own message never enters their inbox list,
    // only Sent, so "two messages fold into one group" is covered by the seeded
    // thread in threads.spec.ts, the unit test
    // `chronological_interleave_of_sent_and_received` and live-node.spec.ts.

    await page.goto("/");
    await waitForApp(page);

    const subject = "Threaded handoff";

    // ── address1 → address2 (fresh compose seeds the thread_id) ──
    await selectIdentity(page, "address1");
    await openCompose(page);
    await fillCompose(page, "address2", subject, "Kicking off the thread.");
    await clickSend(page);
    await expect(
      page.locator('[data-testid="fm-compose-sheet"]'),
    ).toHaveCount(0, { timeout: 5_000 });
    await logout(page);

    // ── address2 receives it, opens the thread, REPLIES via the Reply button.
    await selectIdentity(page, "address2");
    await acceptNewContact(page, subject);
    await expect(page.getByText("Kicking off the thread.")).toBeVisible({
      timeout: 10_000,
    });
    await openThreadGroup(page, subject);

    // The Reply composer must NOT contain the old "> " quoted-body hack — the
    // structured quoted_excerpt chip replaced it (#270).
    await page
      .locator('[data-testid="fm-thread-container"] [data-testid="fm-reply"]')
      .last()
      .dispatchEvent("click");
    const sheet = page.locator('[data-testid="fm-compose-sheet"]');
    await sheet.waitFor({ timeout: 5_000 });
    const replyBody = await sheet
      .locator("textarea.sheet-textarea")
      .inputValue();
    expect(replyBody, "reply body has no legacy '> ' quote hack").not.toContain(
      "> ",
    );
    await sheet.locator("textarea.sheet-textarea").fill("Reply from address2.");
    await clickSend(page);
    await expect(sheet).toHaveCount(0, { timeout: 5_000 });
    await logout(page);

    // ── address1 receives address2's reply. Because the reply went through
    // the Reply button it carries the original thread_id, so it lands under
    // the SAME conversation (subject normalised — "Re: Threaded handoff"
    // strips to "Threaded handoff") as a single thread-group row, not a
    // detached entry.
    await selectIdentity(page, "address1");
    await expect(page.getByText("Reply from address2.")).toBeVisible({
      timeout: 10_000,
    });
    const group = page
      .locator('[data-testid="fm-thread-group"]')
      .filter({ hasText: subject });
    await expect(
      group,
      "address2's threaded reply lands under the one conversation row on address1",
    ).toHaveCount(1, { timeout: 10_000 });

    // Opening it shows the threaded detail carrying the received reply body.
    await openThreadGroup(page, subject);
    const container = page.locator('[data-testid="fm-thread-container"]');
    await expect(container).toContainText("Reply from address2.");
  });
});

test.describe("Sandboxed iframe embedding", () => {
  // The Freenet gateway uses: sandbox="allow-scripts allow-forms allow-popups"
  // (without allow-same-origin, giving the iframe an opaque origin).
  // For local testing we add allow-same-origin so the WASM can load from
  // the dev server. The layout behavior we're testing is the same regardless.
  const sandboxAttrs =
    "allow-scripts allow-forms allow-popups allow-same-origin";

  test("app renders inside a sandboxed iframe", async ({ page }) => {
    const baseURL =
      process.env.FREENET_EMAIL_BASE_URL || "http://127.0.0.1:8092";
    await page.setContent(`
      <!DOCTYPE html>
      <html>
      <body style="margin:0;padding:0;height:100vh;">
        <iframe
          sandbox="${sandboxAttrs}"
          src="${baseURL}"
          style="width:100%;height:100%;border:none;"
        ></iframe>
      </body>
      </html>
    `);

    const iframe = page.frameLocator("iframe");
    // Pre-login renders the app brand block in the redesigned topbar;
    // post-login mounts the .fm-app shell. Either is enough to know
    // the WASM finished booting.
    await iframe
      .locator(".brand-name")
      .first()
      .waitFor({ timeout: 60_000 });
    await expect(iframe.locator(".brand-name").first()).toContainText(
      APP_NAME,
    );
  });
});

test.describe("No horizontal scrollbar at desktop width", () => {
  // The mailbox shell uses a fixed three-column flex layout. At desktop width
  // the sidebar (218px) + list (300px) + flex detail must fit inside the
  // viewport without horizontal overflow.
  test("no overflow at 1280px", async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    const hasHScroll = await page.evaluate(
      () =>
        document.documentElement.scrollWidth >
        document.documentElement.clientWidth,
    );
    expect(hasHScroll).toBe(false);
  });
});

// ── Address book: import contact and display ─────────────────────────────────
//
// This test exercises the address book import flow in offline (example-data,
// no-sync) mode. The pre-login screens (#52 work) still use Bulma; only the
// compose-side recipient badge has moved to the redesigned sheet.
//   1. Build a fake ContactCard payload using browser-native btoa.
//   2. Open the import dialog and paste the encoded token.
//   3. Assert the fingerprint panel appears and the alias pre-fills.
//   4. Complete the import and assert the contact appears in the Contacts section.
//   5. Log in as address1, type the contact alias in the redesigned compose
//      To input, confirm the recipient badge resolves it.

test.describe("Address book: import contact and display", () => {
  test("import contact card → appears in contacts section → compose accepts alias", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    // ── Step 1: build a fake bs58 inbox address ────────────────────────────
    // Post-#249 the wire format is the bare bs58 ContractInstanceId
    // (32-byte hash, 43-44 chars in bs58). The offline (no-sync) build
    // synthesizes deterministic placeholder pubkeys from this address so
    // the fingerprint is stable across runs and the import flow
    // exercises end-to-end without a node.
    const contactCard = "EqJ5YpEEV3XLqEvKWLQHFhGAac2qXzSUoE6k2zbdnXBr";

    // ── Step 2: open the import-contact dialog ────────────────────────────
    await page.locator('[data-testid="fm-contact-import"]').click();

    const importModal = page.locator('[data-testid="fm-import-contact-modal"]');
    await importModal.waitFor({ timeout: 5_000 });

    // ── Step 3: paste the card and assert the fingerprint panel appears ───
    await importModal.locator("textarea").fill(contactCard);

    const fingerprintPanel = page.locator('[data-testid="fm-import-fp"]');
    await expect(fingerprintPanel).toBeVisible({ timeout: 5_000 });

    // bs58 addresses don't carry a suggested alias — the user always
    // chooses their own local label.
    const labelInput = page.locator('input[placeholder="e.g. Alice (work)"]');
    await labelInput.fill("charlie-test");

    // The verify-words block lays each word out in a `.verify-word .w`
    // grid cell — pull all six and form the inline short form.
    const fingerprintWords = await fingerprintPanel
      .locator(".verify-word .w")
      .allTextContents();
    expect(fingerprintWords).toHaveLength(6);
    const fingerprintShort = `${fingerprintWords[0]}-${fingerprintWords[1]}-${fingerprintWords[2]}`;
    const fingerprintFull = fingerprintWords.join("-");

    // ── Step 4: complete import and verify contact appears ────────────────
    await page.locator('[data-testid="fm-import-submit"]').click();

    await expect(page.getByText("Contacts", { exact: true })).toBeVisible({
      timeout: 5_000,
    });

    const contactRow = page.locator(
      '[data-testid="contact-row"][data-alias="charlie-test"]',
    );
    await expect(contactRow).toBeVisible({ timeout: 5_000 });

    await expect(
      contactRow.locator('[data-testid="contact-fingerprint"]'),
    ).toContainText(fingerprintShort);
    await expect(
      contactRow.locator('[data-testid="contact-fingerprint"]'),
    ).toHaveAttribute("title", fingerprintFull);

    await expect(
      contactRow.locator('[data-testid="contact-verify-badge"]'),
    ).toContainText("⚠");

    // ── Step 5: redesigned compose recognises the contact via the badge ────
    await selectIdentity(page, "address1");
    await openCompose(page);

    const sheet = page.locator('[data-testid="fm-compose-sheet"]');
    const toInput = sheet.locator('input[placeholder="alias or address"]');
    await toInput.fill("charlie-test");

    // Badge shows `unverified` (not ticked at import) and the same
    // fingerprint short form as the contact row.
    await expect(
      page.locator('[data-testid="compose-recipient-badge-label"]'),
    ).toContainText("unverified", { timeout: 5_000 });
    await expect(
      page.locator('[data-testid="compose-recipient-fingerprint"]'),
    ).toContainText(fingerprintShort);

    // Sanity: typing a non-existent alias removes the badge.
    await toInput.fill("nobody-here");
    await expect(
      page.locator('[data-testid="compose-recipient-badge"]'),
    ).toHaveCount(0, { timeout: 2_000 });

    // Close the sheet and log out before the contact-removal step.
    await sheet.locator(".sheet-x").click();
    await logout(page);

    // ── Step 6: Remove button removes the contact (regression: needs the
    // login-controller bump in the coroutine to re-render ContactsSection).
    await expect(
      page.locator('[data-testid="contact-row"][data-alias="charlie-test"]'),
    ).toBeVisible();
    await page
      .locator(
        '[data-testid="contact-row"][data-alias="charlie-test"] [data-testid="contact-remove"]',
      )
      .click();
    await expect(
      page.locator('[data-testid="contact-row"][data-alias="charlie-test"]'),
    ).toHaveCount(0, { timeout: 5_000 });
  });
});

// Drafts (issue #47/47a). Offline mode talks to a stubbed delegate path
// (no use-node), so the optimistic local update from the compose form is
// what these tests observe. The delegate roundtrip itself is covered by
// the unit tests in `modules/mail-local-state`.
test.describe("Drafts folder (#47a)", () => {
  test("typing in compose populates Drafts; reopening restores fields", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    await openCompose(page);
    await fillCompose(page, "address2", "draft subject", "draft body text");

    // Close the sheet without sending: draft should persist in the folder.
    const sheet = page.locator('[data-testid="fm-compose-sheet"]');
    await sheet.locator(".sheet-x").click();
    await expect(sheet).toHaveCount(0);

    // Switch to Drafts. The card carries the typed To/subject/body.
    await openNav(page);
    await page.locator('[data-testid="fm-folder-drafts"]').click();
    const draftCard = page
      .locator('[data-testid="fm-draft-card"]')
      .first();
    await expect(draftCard).toBeVisible();
    await expect(draftCard.locator(".msg-sender")).toContainText("address2");
    await expect(draftCard.locator(".msg-subj")).toContainText(
      "draft subject",
    );
    await expect(draftCard.locator(".msg-prev")).toContainText(
      "draft body text",
    );

    // Click the card → compose sheet re-opens with fields prefilled.
    await draftCard.click();
    const reopened = page.locator('[data-testid="fm-compose-sheet"]');
    await reopened.waitFor({ timeout: 5_000 });
    await expect(
      reopened.locator('input[placeholder="alias or address"]'),
    ).toHaveValue("address2");
    await expect(
      reopened.locator('input[placeholder="subject"]'),
    ).toHaveValue("draft subject");
    await expect(reopened.locator("textarea.sheet-textarea")).toHaveValue(
      "draft body text",
    );
  });

  test("Discard removes the draft", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    await openCompose(page);
    await fillCompose(page, "address2", "to be discarded", "throwaway");

    // Discard from the footer button.
    const sheet = page.locator('[data-testid="fm-compose-sheet"]');
    await sheet.getByRole("button", { name: "Discard" }).click();
    await expect(sheet).toHaveCount(0);

    // Drafts folder is empty again.
    await openNav(page);
    await page.locator('[data-testid="fm-folder-drafts"]').click();
    await expect(page.locator('[data-testid="fm-draft-card"]')).toHaveCount(0);
  });

  test("Send removes the draft", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    await openCompose(page);
    await fillCompose(page, "address2", "send and clear", "body");

    await Promise.all([
      page.locator('[data-testid="fm-compose-sheet"]').waitFor({ state: "detached", timeout: 10_000 }),
      clickSend(page),
    ]);

    await openNav(page);
    await page.locator('[data-testid="fm-folder-drafts"]').click();
    await expect(page.locator('[data-testid="fm-draft-card"]')).toHaveCount(0);
  });

  // In-session folder-routing guard (#291): send → message lands in Sent,
  // NOT Drafts. The "Send removes the draft" test above only asserts the
  // Drafts side (the row vanishes); this asserts the positive half — Sent
  // gains exactly the message we just sent — so a regression that drops a
  // sent message on the floor (no Sent card) is caught, not just a leak
  // back into Drafts. No reload: offline mode has no persistence layer
  // (#291 §"Persistence is iso-only"), so this is an in-session routing
  // assert by design. The across-reload variant lives in
  // live-node.spec.ts ("sent message stays in Sent ... across reload").
  test("send routes the message into Sent, not Drafts (#291)", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    await openCompose(page);
    await fillCompose(page, "address2", "routing subj", "routing body");

    await Promise.all([
      page
        .locator('[data-testid="fm-compose-sheet"]')
        .waitFor({ state: "detached", timeout: 10_000 }),
      clickSend(page),
    ]);

    // Positive side: the message is in Sent.
    await openNav(page);
    await page.locator('[data-testid="fm-folder-sent"]').click();
    const sentCards = page.locator('[data-testid="fm-sent-card"]');
    await expect(
      sentCards,
      "sent message lands in Sent (#291 routing guard)",
    ).toHaveCount(1);
    await expect(
      sentCards.first(),
      "the Sent card is the message we just sent",
    ).toContainText("routing subj");

    // Negative side: Drafts holds nothing (no leak, count badge empty).
    await openNav(page);
    await page.locator('[data-testid="fm-folder-drafts"]').click();
    await expect(
      page.locator('[data-testid="fm-draft-card"]'),
      "no draft left behind after send (#291)",
    ).toHaveCount(0);
    await expect(
      page.locator('[data-testid="fm-folder-drafts"] .count'),
      "Drafts count badge empty after send (#291)",
    ).toHaveText("");
  });

  test("draft folder count badge reflects pending drafts", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    const draftsBtn = page.locator('[data-testid="fm-folder-drafts"]');
    // Initially no count badge text.
    await expect(draftsBtn.locator(".count")).toHaveText("");

    await openCompose(page);
    await fillCompose(page, "address2", "counted", "yo");
    const sheet = page.locator('[data-testid="fm-compose-sheet"]');
    await sheet.locator(".sheet-x").click();

    await expect(draftsBtn.locator(".count")).toHaveText("1");
  });
});

// ── Pre-login redesign coverage (issue #52) ───────────────────────────────
//
// These tests pin the redesigned login + address-book flows so they don't
// regress silently. Offline mode's coroutine handles CreateContact /
// DeleteContact only — CreateIdentity is dropped — so the assertions stop
// at the UI surface (form → reveal → dismiss). The actual identity
// commit + delegate roundtrip is exercised by `live-state.spec.ts`.

test.describe("Create-alias reveal stage (#52)", () => {
  test("form → Generate shows six-word fingerprint + amber nudge", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    await page.locator('[data-testid="fm-id-create"]').click();
    await page.locator('[data-testid="fm-create-alias-input"]').fill("mira");
    await page.locator('[data-testid="fm-create-submit"]').click();

    // Reveal stage replaces the form. The six-word grid is rendered as
    // `.verify-word .w` cells inside the heading "Your fingerprint" card.
    await expect(page.getByText("Your fingerprint")).toBeVisible({
      timeout: 5_000,
    });
    const words = await page.locator(".verify-word .w").allTextContents();
    expect(words).toHaveLength(6);
    for (const w of words) {
      expect(w.trim().length).toBeGreaterThan(0);
    }

    // Amber backup nudge.
    await expect(page.getByText(/Back up the key before you continue/)).toBeVisible();

    // Discard returns to hub.
    await page.getByRole("button", { name: "Discard" }).click();
    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="address1"]'),
    ).toBeVisible();
  });

  // #117 — refuse-with-error guard. Typing an alias that already exists
  // in offline mode (`address1`) must NOT advance to the reveal stage; an
  // inline error banner replaces the form's six-word fingerprint reveal.
  test("submitting an existing alias name shows an error and does not reveal keys", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    await page.locator('[data-testid="fm-id-create"]').click();
    await page.locator('[data-testid="fm-create-alias-input"]').fill("address1");
    await page.locator('[data-testid="fm-create-submit"]').click();

    await expect(
      page.getByText(/An identity named "address1" already exists/i),
    ).toBeVisible({ timeout: 3_000 });
    await expect(
      page.getByRole("heading", { name: "Your fingerprint" }),
    ).toHaveCount(0);
  });
});

test.describe("Share modal (#52)", () => {
  test("opens with six-word fingerprint, address, and copy button", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    await page
      .locator('[data-testid="fm-id-row"][data-alias="address1"] [data-testid="fm-id-share"]')
      .click();

    const modal = page.locator('[data-testid="fm-share-modal"]');
    await expect(modal).toBeVisible({ timeout: 5_000 });

    // Six-word fingerprint grid.
    const words = await modal.locator(".verify-word .w").allTextContents();
    expect(words).toHaveLength(6);

    // Token block carries `name@address` (36 characters after the @); the
    // full share text (address + verify line) rides on `data-share-text`.
    const shareText = await modal.getAttribute("data-share-text");
    expect(shareText).toMatch(/^address1@[1-9A-HJ-NP-Za-km-z]{36}\nverify: /);

    // Copy button + close. mobile-chrome stacks columns and pre-login
    // background rows (id-rows, contact-rows, brand) intercept pointer
    // events at the modal-x position, so a synthetic click is needed
    // — same pattern used by the toolbar action tests below.
    await expect(page.locator('[data-testid="fm-share-copy"]')).toBeVisible();
    await modal.locator(".modal-x").dispatchEvent("click");
    await expect(modal).toHaveCount(0);
  });
});

test.describe("Import contact verify-check (#52)", () => {
  test("ticking the verify card flips the contact's badge to verified", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    // Same fake card the offline import test uses, but we tick the
    // verify-check before submitting and assert the row gets the
    // trust-green badge instead of the warn-amber one.
    const contactCard = "AmcVD92D3UjMxgC5JfqgFm78qmKCBmw2qBSDocsfYBJa";

    await page.locator('[data-testid="fm-contact-import"]').click();
    const importModal = page.locator('[data-testid="fm-import-contact-modal"]');
    await importModal.locator("textarea").fill(contactCard);
    await page
      .locator('input[placeholder="e.g. Alice (work)"]')
      .fill("delta-test");

    // Tick the meaningful verify card.
    const check = page.locator('[data-testid="fm-verify-check"]');
    await expect(check).toBeVisible();
    await check.click();
    // Class change confirms the visual lock-in.
    await expect(check).toHaveClass(/checked/);

    await page.locator('[data-testid="fm-import-submit"]').click();

    const row = page.locator(
      '[data-testid="contact-row"][data-alias="delta-test"]',
    );
    await expect(row).toBeVisible({ timeout: 5_000 });
    // Verified path — green ✓ badge, not the amber ⚠ one.
    await expect(
      row.locator('[data-testid="contact-verify-badge"]'),
    ).toContainText("✓");
  });

  // Regression for #87 — promote an unverified contact via the row's
  // Verify button. The row had no escape from `⚠ unverified` short of
  // delete-and-reimport, which also dropped the local description.
  test("Verify button promotes an unverified contact in place (#87)", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    const contactCard = "5kKKaNuU8RXkbZH1J1pzkRRJiGqYJqFFR5rsTBHpAk2y";

    // Import without ticking the verify checkbox.
    await page.locator('[data-testid="fm-contact-import"]').click();
    const importModal = page.locator('[data-testid="fm-import-contact-modal"]');
    await importModal.locator("textarea").fill(contactCard);
    await page
      .locator('input[placeholder="e.g. Alice (work)"]')
      .fill("echo-test");
    await page.locator('[data-testid="fm-import-submit"]').click();

    const row = page.locator(
      '[data-testid="contact-row"][data-alias="echo-test"]',
    );
    await expect(row).toBeVisible({ timeout: 5_000 });
    await expect(
      row.locator('[data-testid="contact-verify-badge"]'),
    ).toContainText("⚠");

    // The ⚠ badge itself is the primary CTA — clicking it opens the
    // verify modal (#228). The adjacent Verify button still works as a
    // fallback (covered below).
    await row.locator('[data-testid="contact-verify-badge"]').click();
    const verifyModal = page.locator('[data-testid="fm-verify-contact-modal"]');
    await expect(verifyModal).toBeVisible({ timeout: 5_000 });
    // Close it via Escape so the rest of the test exercises the explicit Verify button.
    await page.keyboard.press("Escape");
    await expect(verifyModal).toBeHidden({ timeout: 5_000 });

    // Row also exposes an explicit Verify button while the badge is amber.
    await row.locator('[data-testid="fm-contact-verify"]').click();
    await expect(verifyModal).toBeVisible({ timeout: 5_000 });

    // Submit is disabled until the same six-word checkbox is ticked.
    const submit = page.locator('[data-testid="fm-verify-contact-submit"]');
    await expect(submit).toBeDisabled();
    await page.locator('[data-testid="fm-verify-check"]').click();
    await expect(submit).toBeEnabled();
    await submit.click();

    // Modal closes, badge flips to green ✓, and the Verify button is
    // gone (only rendered for unverified rows).
    await expect(verifyModal).toBeHidden();
    await expect(
      row.locator('[data-testid="contact-verify-badge"]'),
    ).toContainText("✓", { timeout: 5_000 });
    await expect(row.locator('[data-testid="fm-contact-verify"]')).toHaveCount(
      0,
    );
  });

  // Two warnings tell the user to rename a contact "in Contacts", which is a
  // list on the identities page and a screen in Settings.
  test("renames a contact in both contact lists", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await page.locator('[data-testid="fm-contact-import"]').click();
    const importModal = page.locator('[data-testid="fm-import-contact-modal"]');
    await importModal.locator("textarea").fill("5kKKaNuU8RXkbZH1J1pzkRRJiGqYJqFFR5rsTBHpAk2y");
    await importModal.locator('input[placeholder="e.g. Alice (work)"]').fill("bob-test");
    await importModal.locator('[data-testid="fm-verify-check"]').click();
    await page.locator('[data-testid="fm-import-submit"]').click();

    const row = (name: string) =>
      page.locator(`[data-testid="contact-row"][data-alias="${name}"]`);
    const input = page.locator('[data-testid="fm-contact-rename-input"]');
    const save = page.locator('[data-testid="fm-contact-rename-submit"]');
    await row("bob-test").locator('[data-testid="fm-contact-rename"]').click();
    await expect(input).toHaveValue("bob-test");
    await expect(input).toHaveAccessibleName("New name for bob-test");

    // A name that is taken is refused, and the editor stays open.
    await input.fill("address1");
    await save.click();
    await expect(row("bob-test").getByRole("alert")).toContainText("one of your identities");
    await input.fill("robert-test");
    await input.press("Enter");
    await expect(row("robert-test")).toBeVisible();
    await expect(row("bob-test")).toHaveCount(0);
    await expect(input).toHaveCount(0);
    await expect(
      row("robert-test").locator('[data-testid="contact-verify-badge"]'),
    ).toContainText("✓");

    // Settings, Contacts.
    await selectIdentity(page, "address1");
    await openNav(page);
    await page.locator('[data-testid="fm-sidebar-contacts"]').click();
    const listed = page.locator(".fm-contact-row .alias");
    await expect(listed.filter({ hasText: "robert-test" })).toBeVisible();
    await page.getByRole("button", { name: "Rename contact robert-test" }).click();
    await input.fill("rob-test");
    await save.click();
    await expect(listed.filter({ hasText: "rob-test" })).toBeVisible();
    await expect(listed.filter({ hasText: "robert-test" })).toHaveCount(0);
    await page.locator('[data-testid="fm-settings-back"]').click();

    // Compose knows the contact by the new name only.
    await openCompose(page);
    const to = page.locator('[data-testid="fm-compose-sheet"] input[placeholder="alias or address"]');
    await to.fill("rob-test");
    const badge = page.locator('[data-testid="compose-recipient-badge-label"]');
    await expect(badge).toHaveText("verified");
    await to.fill("bob-test");
    await expect(badge).toHaveCount(0);
  });
});

// Recovery key for the committed v2 JSON fixture's seeds. Pinned by the
// `fixed_test_vector` unit test in ui/src/app/backup_token.rs; both encode
// the same keys, so restoring either must show the same fingerprint.
const FIXTURE_TOKEN =
  "fmail-key-1:Ax4ijNhMohvn7t2FBdYENew4FSw2LERAQm36723fcqM8q2fzYT4re5MvYhBJjLckN1iBpybsSW4VW6UKgwBEkRspZvMH5LEzKcGe2Ag9k86C7eHeaB7UE3cVEroRp8wMbwxywGL95";
const FIXTURE_JSON_PATH = path.join(
  __dirname,
  "..",
  "src",
  "app",
  "testdata",
  "identity-backup-v2.json",
);

async function openRestoreForm(page: Page) {
  await page.goto("/");
  await waitForApp(page);
  await page.locator('[data-testid="fm-id-restore"]').click();
  await expect(page.getByText("Restore identity")).toBeVisible({
    timeout: 5_000,
  });
}

async function recoveredWords(page: Page): Promise<string[]> {
  const cells = page.locator(".verify-words", { hasText: "Recovered fingerprint" })
    .locator(".verify-word .w");
  await expect(cells).toHaveCount(6);
  return (await cells.allTextContents()).map((w) => w.trim());
}

// The two fingerprint words an identity row shows ("Fingerprint w1 w2").
async function rowFingerprint(page: Page, alias: string): Promise<string> {
  const row = page.locator(`[data-testid="fm-id-row"][data-alias="${alias}"]`);
  return (await row.locator(".id-fp").innerText()).replace(/Fingerprint/i, "").trim();
}

// Settings → Account for the currently open identity.
async function openAccountSettings(page: Page) {
  await page.locator('[data-testid="fm-settings-btn"]').click();
  await page.locator('[data-testid="fm-settings-shell"]').waitFor({ timeout: 5_000 });
  await page
    .locator('[data-testid="fm-settings-nav-item"][data-screen="account"]')
    .click();
}

const NOT_BACKED_UP = "This identity has not been backed up.";

// Make both local clipboard paths fail, as they do in some sandboxed
// browsers: execCommand returns false and the Clipboard API rejects.
async function breakLocalClipboard(page: Page) {
  await page.addInitScript(() => {
    document.execCommand = () => false;
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: () => Promise.reject(new Error("blocked")) },
    });
  });
}

// Clipboard writes that take `ms` to settle: execCommand fails and the
// Clipboard API resolves late, so a copy stays in flight for a while.
async function slowClipboard(page: Page, ms: number) {
  await page.addInitScript((delay) => {
    document.execCommand = () => false;
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: () => new Promise<void>((resolve) => setTimeout(resolve, delay)),
      },
    });
  }, ms);
}

// Clipboard API whose writes the TEST settles: execCommand fails so every
// copy goes down the async path, and each writeText promise waits on
// window.__copies[i] until `settleCopy(page, i, ok)` resolves or rejects
// it. No timers, so the sequence is driven by the test, not by elapsed time.
async function manualClipboard(page: Page) {
  await page.addInitScript(() => {
    document.execCommand = () => false;
    const w = window as unknown as {
      __copies: Array<{ resolve: () => void; reject: (e: Error) => void }>;
    };
    w.__copies = [];
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: () =>
          new Promise<void>((resolve, reject) => w.__copies.push({ resolve, reject })),
      },
    });
  });
}

async function copiesStarted(page: Page): Promise<number> {
  return page.evaluate(
    () => (window as unknown as { __copies: unknown[] }).__copies.length,
  );
}

async function settleCopy(page: Page, index: number, ok: boolean) {
  await page.evaluate(
    ([i, success]) => {
      const c = (
        window as unknown as {
          __copies: Array<{ resolve: () => void; reject: (e: Error) => void }>;
        }
      ).__copies[i as number];
      if (success) c.resolve();
      else c.reject(new Error("blocked"));
    },
    [index, ok] as const,
  );
}

async function startCreateWithPanel(page: Page, alias: string) {
  await page.goto("/");
  await waitForApp(page);
  await page.locator('[data-testid="fm-id-create"]').click();
  await page.locator('[data-testid="fm-create-alias-input"]').fill(alias);
  await page.locator('[data-testid="fm-create-submit"]').click();
  await page.locator('[data-testid="fm-create-backup-now"]').click();
  return page.locator('[data-testid="fm-backup-panel"]');
}

test.describe("Restore backup card (#52)", () => {
  test("offers paste + upload, with Restore disabled until input parses", async ({
    page,
  }) => {
    await openRestoreForm(page);

    await expect(
      page.getByText(/Recovery keys and backup files are private keys\./),
    ).toBeVisible();
    const paste = page.locator('[data-testid="fm-restore-paste"]');
    await expect(paste).toBeVisible();
    // The key must not be learned, corrected or capitalised by the browser.
    await expect(paste).toHaveAttribute("autocomplete", "off");
    await expect(paste).toHaveAttribute("spellcheck", "false");
    await expect(paste).toHaveAttribute("autocapitalize", "off");
    await expect(paste).toHaveAttribute("autocorrect", "off");
    await expect(page.locator('[data-testid="fm-restore-file"]')).toBeVisible();
    await expect(page.locator('[data-testid="fm-restore-file"]')).toHaveAttribute(
      "accept",
      ".json,.txt",
    );
    await expect(page.locator('[data-testid="fm-restore-submit"]')).toBeDisabled();

    // Cancel returns to hub.
    await page.getByRole("button", { name: "Cancel" }).click();
    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="address1"]'),
    ).toBeVisible();
  });

  // Settings is open over an inbox, where the form used not to be drawn at
  // all: the button did nothing, and the form appeared after logging out.
  test("Restore in Settings opens the form, and closing it returns to the inbox", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");
    const app = page.locator('[data-testid="fm-app"]');
    const paste = page.locator('[data-testid="fm-restore-paste"]');
    const restore = page.getByRole("button", { name: "Restore…", exact: true });

    await openAccountSettings(page);
    await restore.click();
    await expect(paste).toBeVisible();
    await page.getByRole("button", { name: "Cancel" }).click();
    await expect(paste).toHaveCount(0);
    await expect(app).toBeVisible();
    await expect(page.locator(".list-title")).toContainText("Inbox");
    await expect(page.locator('[data-testid="fm-settings-shell"]')).toHaveCount(0);

    // Restoring works from here too, and leaves the same inbox open.
    await openAccountSettings(page);
    await restore.click();
    await paste.fill(FIXTURE_TOKEN);
    await page.locator('[data-testid="fm-restore-alias"]').fill("from-settings");
    await page.locator('[data-testid="fm-restore-submit"]').click();
    await expect(paste).toHaveCount(0);
    await expect(app).toBeVisible();
    await openAccountSettings(page);
    await expect(page.locator('[data-testid="fm-settings-ident-switcher"]')).toContainText(
      "address1",
    );
    await page.locator('[data-testid="fm-settings-back"]').click();
    await logout(page);
    await expect(paste).toHaveCount(0);
    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="from-settings"]'),
    ).toBeVisible();
  });

  test("pasting a recovery key enables Restore; a bad paste shows an error", async ({
    page,
  }) => {
    await openRestoreForm(page);
    const paste = page.locator('[data-testid="fm-restore-paste"]');
    const submit = page.locator('[data-testid="fm-restore-submit"]');
    const error = page.locator('[data-testid="fm-restore-error"]');

    // Wrong kind of text.
    await paste.fill("hello, this is not a key");
    await expect(error).toContainText("isn't a Freenet Mail recovery key");
    await expect(submit).toBeDisabled();

    // Truncated by one character.
    await paste.fill(FIXTURE_TOKEN.slice(0, -1));
    await expect(error).toContainText("too short");
    await expect(submit).toBeDisabled();

    // One character changed.
    const i = FIXTURE_TOKEN.length - 20;
    const swapped =
      FIXTURE_TOKEN.slice(0, i) +
      (FIXTURE_TOKEN[i] === "x" ? "y" : "x") +
      FIXTURE_TOKEN.slice(i + 1);
    await paste.fill(swapped);
    await expect(error).toContainText("at least one character is wrong");
    await expect(submit).toBeDisabled();

    // Valid key with an auto-capitalised prefix, wrapped the way a password
    // manager might (CRLF + spaces).
    const capitalised = "F" + FIXTURE_TOKEN.slice(1);
    await paste.fill(`  ${capitalised.slice(0, 50)}\r\n${capitalised.slice(50)}  \n`);
    await expect(error).toHaveCount(0);
    await expect(submit).toBeEnabled();
    expect(await recoveredWords(page)).toHaveLength(6);
    // Recovery keys carry no name: the form asks for one.
    await expect(page.getByText("Recovery keys don't include a name.")).toBeVisible();
    await submit.click();
    await expect(page.getByText("Choose an alias for this identity.")).toBeVisible();
  });

  test("typing a key by hand doesn't flag it as wrong before it could be complete", async ({
    page,
  }) => {
    await openRestoreForm(page);
    const paste = page.locator('[data-testid="fm-restore-paste"]');
    const error = page.locator('[data-testid="fm-restore-error"]');

    // Type the first part one key at a time: still incomplete, no error.
    await paste.pressSequentially(FIXTURE_TOKEN.slice(0, 20));
    await expect(error).toHaveCount(0);
    // Leaving the box shows what's wrong with it as it stands.
    await page.locator('[data-testid="fm-restore-alias"]').focus();
    await expect(error).toContainText("too short");

    // A character that can never be valid is flagged straight away.
    await paste.focus();
    await paste.press("End");
    await paste.press("0");
    await expect(error).toContainText("can't appear in one");
  });

  test("select-all + paste of a same-length bad key is checked at once, not treated as typing", async ({
    page,
    context,
    browserName,
  }) => {
    test.skip(browserName !== "chromium", "uses the Chromium clipboard permission");
    await context.grantPermissions(["clipboard-read", "clipboard-write"]);
    await openRestoreForm(page);
    const paste = page.locator('[data-testid="fm-restore-paste"]');
    const error = page.locator('[data-testid="fm-restore-error"]');
    await paste.fill(FIXTURE_TOKEN);
    await expect(error).toHaveCount(0);

    // Same length, truncated payload + junk: too short once decoded, which
    // would be held back if this counted as typing.
    const bad = FIXTURE_TOKEN.slice(0, -1) + " ";
    await page.evaluate((t) => navigator.clipboard.writeText(t), bad);
    await paste.focus();
    await page.keyboard.press("ControlOrMeta+A");
    await page.keyboard.press("ControlOrMeta+V");
    await expect(paste).toHaveValue(bad);
    await expect(error).toContainText("too short");
  });

  test("restores from an uploaded v2 JSON file, matching the recovery key", async ({
    page,
  }) => {
    await openRestoreForm(page);

    // Fingerprint from the pasted recovery key...
    await page.locator('[data-testid="fm-restore-paste"]').fill(FIXTURE_TOKEN);
    const fromToken = await recoveredWords(page);

    // ...must equal the fingerprint from the legacy JSON file of the same keys.
    const file = page.locator('[data-testid="fm-restore-file"]');
    await file.setInputFiles(FIXTURE_JSON_PATH);
    await expect(page.getByText("Loaded from identity-backup-v2.json.")).toBeVisible();
    const alias = page.locator('[data-testid="fm-restore-alias"]');
    await expect(alias).toHaveValue("fixture-alice");
    expect(await recoveredWords(page)).toEqual(fromToken);
    // The picker is cleared, so choosing the same file again re-reads it.
    await expect(file).toHaveValue("");

    // Switching to a pasted key (which carries no name) drops the file's
    // alias rather than restoring the key under a stale name.
    await page.locator('[data-testid="fm-restore-paste"]').fill(FIXTURE_TOKEN);
    await expect(alias).toHaveValue("");
    await file.setInputFiles(FIXTURE_JSON_PATH);
    await expect(alias).toHaveValue("fixture-alice");

    // Provenance is per field: after editing only the description, a
    // pasted key still drops the file's alias but keeps the typed text.
    const desc = page.getByPlaceholder("e.g. work");
    await expect(desc).toHaveValue("committed v2 test fixture");
    await desc.fill("my own words");
    await page.locator('[data-testid="fm-restore-paste"]').fill(FIXTURE_TOKEN);
    await expect(alias).toHaveValue("");
    await expect(desc).toHaveValue("my own words");
    await file.setInputFiles(FIXTURE_JSON_PATH);
    await expect(alias).toHaveValue("fixture-alice");

    const submit = page.locator('[data-testid="fm-restore-submit"]');
    await expect(submit).toBeEnabled();
    await submit.click();
    // The restored identity appears with the fingerprint the form showed.
    await expect(page.getByText("Restore identity")).toHaveCount(0);
    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="fixture-alice"]'),
    ).toBeVisible();
    expect(await rowFingerprint(page, "fixture-alice")).toBe(fromToken.slice(0, 2).join(" "));
  });

  test("an old v1 JSON backup is rejected with a visible error", async ({
    page,
  }) => {
    await openRestoreForm(page);
    await page.locator('[data-testid="fm-restore-file"]').setInputFiles({
      name: "old-backup.json",
      mimeType: "application/json",
      buffer: Buffer.from(
        JSON.stringify({
          version: 1,
          alias: "old",
          description: "",
          keys: { rsa_key_bytes: [1, 2, 3] },
        }),
      ),
    });
    await expect(page.locator('[data-testid="fm-restore-error"]')).toContainText(
      "early pre-release",
    );
    await expect(page.locator('[data-testid="fm-restore-submit"]')).toBeDisabled();
  });
});

test.describe("Recovery key backup panel", () => {
  test.beforeEach(async ({ context, browserName }) => {
    // Lets the test read the clipboard back. Chromium-only API; the
    // configured projects are all Chromium.
    if (browserName === "chromium") {
      await context.grantPermissions(["clipboard-read", "clipboard-write"]);
    }
  });

  test("identity row: masked key, copy, reveal, confirm, and the stamp lands", async ({
    page,
    browserName,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    const row = page.locator('[data-testid="fm-id-row"][data-alias="address1"]');
    const rowFp = await rowFingerprint(page, "address1");

    await row.locator('[data-testid="fm-id-backup"]').click();
    const modal = page.locator('[data-testid="fm-backup-modal"]');
    await expect(modal).toBeVisible();

    // Masked by default: the secret is not in the DOM until revealed.
    await expect(modal.locator('[data-testid="fm-backup-key-masked"]')).toBeVisible();
    await expect(modal.locator('[data-testid="fm-backup-key"]')).toHaveCount(0);
    const maskedText = await modal.innerText();
    const maskedTree = await modal.ariaSnapshot();
    await expect(modal.locator('[data-testid="fm-backup-entry-title"]')).toHaveText(
      `Freenet Mail: address1 (${rowFp})`,
    );

    // Copy without revealing; "Copied" only on confirmed success.
    await modal.locator('[data-testid="fm-backup-copy"]').click();
    await expect(modal.locator('[data-testid="fm-backup-status"]')).toContainText(
      "Copied.",
    );
    await expect(modal.locator('[data-testid="fm-backup-copy"]')).toHaveText("Copied");

    // One fixed-label toggle; state is aria-pressed, and aria-controls
    // points at exactly one element (ids are per panel).
    const toggle = modal.locator('[data-testid="fm-backup-reveal"]');
    await expect(toggle).toHaveText("Show key");
    await expect(toggle).toHaveAttribute("aria-pressed", "false");
    const controls = await toggle.getAttribute("aria-controls");
    expect(controls).toMatch(/^fm-backup-key-value-\d+$/);
    await expect(page.locator(`#${controls}`)).toHaveCount(1);
    await toggle.click();
    await expect(toggle).toHaveText("Show key");
    await expect(toggle).toHaveAttribute("aria-pressed", "true");
    const keyBox = modal.locator('[data-testid="fm-backup-key"]');
    // The revealed key is announced as a labelled, read-only text box.
    await expect(modal.getByRole("textbox", { name: "Recovery key" })).toBeVisible();
    const token = (await keyBox.innerText()).trim();
    expect(token).toMatch(/^fmail-key-1:[1-9A-HJ-NP-Za-km-z]+$/);
    expect(token.length).toBeLessThan(170);
    const payload = token.slice("fmail-key-1:".length);

    // Neither the visible text nor the accessibility tree held the payload
    // while masked, and hiding removes it again.
    expect(maskedText).not.toContain(payload);
    expect(maskedTree).not.toContain(payload);
    await toggle.click();
    await expect(keyBox).toHaveCount(0);
    expect(await modal.innerText()).not.toContain(payload);
    expect(await modal.ariaSnapshot()).not.toContain(payload);

    if (browserName === "chromium") {
      const clip = await page.evaluate(() => navigator.clipboard.readText());
      expect(clip).toBe(token);
    }

    // Confirm, close, and check the stamp actually landed in Settings.
    await modal.locator('[data-testid="fm-backup-saved"]').click();
    await expect(modal.locator('[data-testid="fm-backup-saved-note"]')).toBeVisible();
    await modal.getByRole("button", { name: "Close", exact: true }).click();
    await expect(modal).toHaveCount(0);
    await selectIdentity(page, "address1");
    await openAccountSettings(page);
    await expect(page.getByText(NOT_BACKED_UP)).toHaveCount(0);
    await expect(page.locator(".fm-row-set", { hasText: "Last backup" })).not.toContainText(
      "Never",
    );
  });

  test("restoring a key that is already on this device says so instead of duplicating it", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    const row = page.locator('[data-testid="fm-id-row"][data-alias="address1"]');
    await row.locator('[data-testid="fm-id-backup"]').click();
    const modal = page.locator('[data-testid="fm-backup-modal"]');
    await modal.locator('[data-testid="fm-backup-reveal"]').click();
    const token = (await modal.locator('[data-testid="fm-backup-key"]').innerText()).trim();
    await modal.getByRole("button", { name: "Close", exact: true }).click();

    await page.locator('[data-testid="fm-id-restore"]').click();
    await page.locator('[data-testid="fm-restore-paste"]').fill(token);
    await expect(page.locator('[data-testid="fm-restore-existing"]')).toContainText(
      "already on this device, as “address1”",
    );
    await page.locator('[data-testid="fm-restore-alias"]').fill("address1-copy");
    await expect(page.locator('[data-testid="fm-restore-submit"]')).toBeDisabled();
  });

  test("a press inside the dialog that ends on the backdrop doesn't close it", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await page
      .locator('[data-testid="fm-id-row"][data-alias="address1"] [data-testid="fm-id-backup"]')
      .click();
    const modal = page.locator('[data-testid="fm-backup-modal"]');
    await expect(modal).toBeVisible();
    const box = (await modal.boundingBox())!;
    // A point on the veil beside the dialog (clear of the body margin).
    const veil = { x: Math.max(14, box.x / 2), y: box.y + box.height / 2 };
    // Drag-select from inside the dialog out onto the veil.
    await page.mouse.move(box.x + box.width / 2, box.y + 60);
    await page.mouse.down();
    await page.mouse.move(veil.x, veil.y, { steps: 5 });
    await page.mouse.up();
    await expect(modal).toBeVisible();
    // A real backdrop click still closes it.
    await page.mouse.click(veil.x, veil.y);
    await expect(modal).toHaveCount(0);
  });

  test("when copying fails, the panel says so and doesn't count it as exported", async ({
    page,
  }) => {
    await breakLocalClipboard(page);
    await page.goto("/");
    await waitForApp(page);
    await page.locator('[data-testid="fm-id-create"]').click();
    await page.locator('[data-testid="fm-create-alias-input"]').fill("nocopy");
    await page.locator('[data-testid="fm-create-submit"]').click();
    await page.locator('[data-testid="fm-create-backup-now"]').click();
    const panel = page.locator('[data-testid="fm-backup-panel"]');

    await panel.locator('[data-testid="fm-backup-copy"]').click();
    await expect(panel.locator('[data-testid="fm-backup-status"]')).toContainText(
      "Couldn't copy",
    );
    await expect(panel.locator('[data-testid="fm-backup-copy"]')).toHaveText(
      "Copy recovery key",
    );
    // A failed copy didn't arm the "key already left the browser" warning:
    // Discard goes straight back to the hub.
    await page.getByRole("button", { name: "Discard", exact: true }).click();
    await expect(page.getByText("Discard backed-up identity?")).toHaveCount(0);
    await expect(page.locator('[data-testid="fm-id-create"]')).toBeVisible();
  });

  test("Discard while a copy is still in flight warns as if it had landed", async ({
    page,
  }) => {
    await slowClipboard(page, 4_000);
    await page.goto("/");
    await waitForApp(page);
    await page.locator('[data-testid="fm-id-create"]').click();
    await page.locator('[data-testid="fm-create-alias-input"]').fill("slowcopy");
    await page.locator('[data-testid="fm-create-submit"]').click();
    await page.locator('[data-testid="fm-create-backup-now"]').click();
    const panel = page.locator('[data-testid="fm-backup-panel"]');

    await panel.locator('[data-testid="fm-backup-copy"]').click();
    // Nothing has settled yet...
    await expect(panel.locator('[data-testid="fm-backup-status"]')).toHaveText("");
    // ...but the key may still reach the clipboard, so Discard must warn.
    await page.getByRole("button", { name: "Discard", exact: true }).click();
    await expect(page.getByText("Discard backed-up identity?")).toBeVisible();
  });

  // Review #349 round 3, sequence A: the discard dialog unmounts the panel
  // while its copy is in flight. When that copy then FAILS, nothing reached
  // the clipboard, so a later Discard must not warn.
  test("a copy that fails after the discard dialog unmounted the panel doesn't leave a stale warning", async ({
    page,
  }) => {
    await manualClipboard(page);
    const panel = await startCreateWithPanel(page, "seqa");
    const discard = page.locator('[data-testid="fm-create-discard"]');
    const warning = page.getByText("Discard backed-up identity?");

    await panel.locator('[data-testid="fm-backup-copy"]').click();
    await expect.poll(() => copiesStarted(page)).toBe(1);
    await expect(discard).toHaveAttribute("data-copies-in-flight", "1");
    await discard.click();
    await expect(warning).toBeVisible();
    await page.getByRole("button", { name: "Go back" }).click();

    // The first copy fails while its panel is gone (a new one is mounted).
    await settleCopy(page, 0, false);
    await expect(discard).toHaveAttribute("data-copies-in-flight", "0");
    await expect(discard).toHaveAttribute("data-key-exported", "false");
    await discard.click();
    await expect(warning).toHaveCount(0);
    await expect(page.locator('[data-testid="fm-id-create"]')).toBeVisible();
  });

  // Sequence B: copy 1 is in flight across the remount; copy 2 from the
  // remounted panel fails first. Copy 1 may still land, and then does, so
  // Discard must keep warning throughout, first because copy 1 is in
  // flight and then because it landed.
  test("a later failed copy can't clear the warning for an earlier copy still in flight", async ({
    page,
  }) => {
    await manualClipboard(page);
    const panel = await startCreateWithPanel(page, "seqb");
    const discard = page.locator('[data-testid="fm-create-discard"]');
    const warning = page.getByText("Discard backed-up identity?");
    const goBack = page.getByRole("button", { name: "Go back" });

    await panel.locator('[data-testid="fm-backup-copy"]').click();
    await expect.poll(() => copiesStarted(page)).toBe(1);
    await discard.click();
    await expect(warning).toBeVisible();
    await goBack.click();

    // Copy 2, on the remounted panel, fails.
    await panel.locator('[data-testid="fm-backup-copy"]').click();
    await expect.poll(() => copiesStarted(page)).toBe(2);
    await settleCopy(page, 1, false);
    await expect(panel.locator('[data-testid="fm-backup-status"]')).toContainText(
      "Couldn't copy",
    );
    // Copy 1 is still in flight: nothing landed yet, but Discard warns.
    await expect(discard).toHaveAttribute("data-copies-in-flight", "1");
    await expect(discard).toHaveAttribute("data-key-exported", "false");
    await discard.click();
    await expect(warning).toBeVisible();
    await goBack.click();

    // Copy 1 lands after its panel was unmounted: now it counts as landed,
    // and Discard warns for that reason.
    await settleCopy(page, 0, true);
    await expect(discard).toHaveAttribute("data-copies-in-flight", "0");
    await expect(discard).toHaveAttribute("data-key-exported", "true");
    await discard.click();
    await expect(warning).toBeVisible();
  });

  // A copy of a DISCARDED key that lands later must not count against the
  // next key: the reachable discard path, end to end. (Generating again
  // with the same create flow mounted isn't possible in the UI: once keys
  // are revealed, both Discard paths and Continue close the form.) This
  // test checks the user-visible result only; it doesn't pin which guard
  // stops the report. The tracker-access arms are unit-tested in
  // backup_panel.rs (`classify_tracker_write_covers_every_error_variant`).
  test("a copy of a discarded key that lands later doesn't mark the next key as copied", async ({
    page,
  }) => {
    await manualClipboard(page);
    const panel = await startCreateWithPanel(page, "oldkey");
    const discard = page.locator('[data-testid="fm-create-discard"]');

    await panel.locator('[data-testid="fm-backup-copy"]').click();
    await expect.poll(() => copiesStarted(page)).toBe(1);
    await discard.click();
    await page.getByRole("button", { name: "Discard anyway" }).click();
    await expect(page.locator('[data-testid="fm-id-create"]')).toBeVisible();

    // A new identity, then the OLD copy succeeds.
    await page.locator('[data-testid="fm-id-create"]').click();
    await page.locator('[data-testid="fm-create-alias-input"]').fill("newkey");
    await page.locator('[data-testid="fm-create-submit"]').click();
    await expect(discard).toHaveAttribute("data-key-exported", "false");
    await settleCopy(page, 0, true);

    // Proof the settle ran before we look: a copy started now gets the next
    // slot and settles too, after the old one.
    await page.locator('[data-testid="fm-create-backup-now"]').click();
    await panel.locator('[data-testid="fm-backup-copy"]').click();
    await expect.poll(() => copiesStarted(page)).toBe(2);
    await settleCopy(page, 1, false);
    await expect(panel.locator('[data-testid="fm-backup-status"]')).toContainText(
      "Couldn't copy",
    );
    await expect(discard).toHaveAttribute("data-copies-in-flight", "0");
    await expect(discard).toHaveAttribute("data-key-exported", "false");
    await discard.click();
    await expect(page.getByText("Discard backed-up identity?")).toHaveCount(0);
  });

  test("the download gap is app-wide: a second key within 2s is refused, not silently lost", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    let downloads = 0;
    page.on("download", () => {
      downloads += 1;
    });
    const modal = page.locator('[data-testid="fm-backup-modal"]');

    await page
      .locator('[data-testid="fm-id-row"][data-alias="address1"] [data-testid="fm-id-backup"]')
      .click();
    await modal.locator('[data-testid="fm-backup-download"]').click();
    await expect(modal.locator('[data-testid="fm-backup-status"]')).toContainText(
      "Downloading freenet-identity-address1.txt",
    );
    await modal.getByRole("button", { name: "Close", exact: true }).click();

    // A different identity's panel, straight away.
    await page
      .locator('[data-testid="fm-id-row"][data-alias="address2"] [data-testid="fm-id-backup"]')
      .click();
    await modal.locator('[data-testid="fm-backup-download"]').click();
    const status = modal.locator('[data-testid="fm-backup-status"]');
    // A notice, not a failure.
    await expect(status).toContainText(
      "Another download just went out. Wait a moment and try again.",
    );
    await expect(status).not.toContainText("Downloading");
    await expect(status).not.toContainText("failed");
    expect(downloads).toBe(1);

    // Once the gap has passed it goes through. Retry until it does, rather
    // than sleeping a guessed interval; a refused attempt doesn't restart
    // the gap.
    const download = modal.locator('[data-testid="fm-backup-download"]');
    await expect(async () => {
      await expect(download).toBeEnabled();
      await download.click();
      await expect(status).toContainText("Downloading freenet-identity-address2.txt", {
        timeout: 500,
      });
    }).toPass({ timeout: 10_000 });
    await expect.poll(() => downloads).toBe(2);
  });

  test("create flow: confirming the backup before creating clears the Settings banner", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await page.locator('[data-testid="fm-id-create"]').click();
    await page.locator('[data-testid="fm-create-alias-input"]').fill("mira");
    await page.locator('[data-testid="fm-create-submit"]').click();
    await expect(page.getByText("Your fingerprint")).toBeVisible({ timeout: 5_000 });

    await expect(page.locator('[data-testid="fm-backup-panel"]')).toHaveCount(0);
    await page.locator('[data-testid="fm-create-backup-now"]').click();
    const panel = page.locator('[data-testid="fm-backup-panel"]');
    await expect(panel).toBeVisible();
    await expect(panel.locator('[data-testid="fm-backup-entry-title"]')).toContainText(
      "Freenet Mail: mira (",
    );

    // Copying marks the key as having left the browser, so Discard warns.
    await panel.locator('[data-testid="fm-backup-copy"]').click();
    await expect(panel.locator('[data-testid="fm-backup-status"]')).toContainText(
      "Copied.",
    );
    await page.getByRole("button", { name: "Discard", exact: true }).click();
    await expect(page.getByText("Discard backed-up identity?")).toBeVisible();
    await page.getByRole("button", { name: "Go back" }).click();

    await panel.locator('[data-testid="fm-backup-saved"]').click();
    await expect(panel.locator('[data-testid="fm-backup-saved-note"]')).toBeVisible();
    await page.locator('[data-testid="fm-create-confirm"]').click();

    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="mira"]'),
    ).toBeVisible();
    await selectIdentity(page, "mira");
    await openAccountSettings(page);
    await expect(page.getByText(NOT_BACKED_UP)).toHaveCount(0);
  });

  test("create flow: copying without confirming leaves the identity not backed up", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await page.locator('[data-testid="fm-id-create"]').click();
    await page.locator('[data-testid="fm-create-alias-input"]').fill("lena");
    await page.locator('[data-testid="fm-create-submit"]').click();
    await page.locator('[data-testid="fm-create-backup-now"]').click();
    const panel = page.locator('[data-testid="fm-backup-panel"]');
    await panel.locator('[data-testid="fm-backup-copy"]').click();
    await expect(panel.locator('[data-testid="fm-backup-status"]')).toContainText(
      "Copied.",
    );
    await page.locator('[data-testid="fm-create-confirm"]').click();

    await selectIdentity(page, "lena");
    await openAccountSettings(page);
    await expect(page.getByText(NOT_BACKED_UP)).toBeVisible();
  });

  test("settings: Back up now opens the panel; download alone isn't a backup; confirming is", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");
    await openAccountSettings(page);

    const banner = page.getByText(NOT_BACKED_UP);
    await expect(banner).toBeVisible();
    await page.locator('[data-testid="fm-settings-backup"]').click();
    const panel = page.locator('[data-testid="fm-backup-panel"]');
    await expect(panel).toBeVisible();
    // The button sits at the bottom of a scrolled screen and the panel opens
    // at the top: it must be scrolled into view, not left off-screen.
    await expect(panel).toBeInViewport();

    // Scroll away and press Back up now again: the open panel comes back.
    await page.locator('[data-testid="fm-settings-backup"]').scrollIntoViewIfNeeded();
    await expect(panel).not.toBeInViewport();
    await page.locator('[data-testid="fm-settings-backup"]').click();
    await expect(panel).toBeInViewport();

    // The downloaded file holds exactly the recovery key.
    await panel.locator('[data-testid="fm-backup-reveal"]').click();
    const token = (await panel.locator('[data-testid="fm-backup-key"]').innerText()).trim();
    const downloadEvent = page.waitForEvent("download");
    await panel.locator('[data-testid="fm-backup-download"]').click();
    const download = await downloadEvent;
    expect(download.suggestedFilename()).toBe("freenet-identity-address1.txt");
    const content = fs.readFileSync((await download.path())!, "utf8");
    expect(content).toBe(`${token}\n`);
    await expect(panel.locator('[data-testid="fm-backup-status"]')).toContainText(
      "freenet-identity-address1.txt",
    );

    // Downloading is not a backup confirmation.
    await page.locator(".bk-card-body").getByRole("button", { name: "Close" }).click();
    await expect(banner).toBeVisible();
    await expect(page.locator(".fm-row-set", { hasText: "Last backup" })).toContainText(
      "Never",
    );

    await page.locator('[data-testid="fm-settings-backup"]').click();
    await panel.locator('[data-testid="fm-backup-saved"]').click();
    await expect(panel).toHaveCount(0);
    await expect(banner).toHaveCount(0);
    await expect(
      page.locator(".fm-row-set", { hasText: "Last backup" }),
    ).not.toContainText("Never");
  });

  test("settings: switching identity closes the panel and can't mark the other identity", async ({
    page,
    isMobile,
  }) => {
    test.skip(isMobile, "the settings identity switcher is desktop-only");
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");
    await openAccountSettings(page);

    await page.locator('[data-testid="fm-settings-backup"]').click();
    const panel = page.locator('[data-testid="fm-backup-panel"]');
    await panel.locator('[data-testid="fm-backup-reveal"]').click();
    await panel.locator('[data-testid="fm-backup-copy"]').click();
    await expect(panel.locator('[data-testid="fm-backup-status"]')).toContainText(
      "Copied.",
    );

    // Switch to address2 from the settings sidebar.
    await page.locator('[data-testid="fm-settings-ident-switcher"]').click();
    await page.getByRole("option", { name: /address2/ }).click();
    await expect(page.locator(".fm-set-ident-name")).toHaveText("address2");

    // The panel closed with the switch; address2 is still not backed up.
    await expect(panel).toHaveCount(0);
    await expect(page.getByText(NOT_BACKED_UP)).toBeVisible();
    await expect(page.locator(".fm-row-set", { hasText: "Last backup" })).toContainText(
      "Never",
    );

    // Opening it for address2 starts fresh: key hidden, nothing copied.
    await page.locator('[data-testid="fm-settings-backup"]').click();
    await expect(panel.locator('[data-testid="fm-backup-key-masked"]')).toBeVisible();
    await expect(panel.locator('[data-testid="fm-backup-copy"]')).toHaveText(
      "Copy recovery key",
    );
    await expect(panel.locator('[data-testid="fm-backup-entry-title"]')).toContainText(
      "address2",
    );

    // Back on address1, its panel is closed and it was never confirmed.
    await page.locator('[data-testid="fm-settings-ident-switcher"]').click();
    await page.getByRole("option", { name: /address1/ }).click();
    await expect(page.locator(".fm-set-ident-name")).toHaveText("address1");
    await expect(panel).toHaveCount(0);
    await expect(page.getByText(NOT_BACKED_UP)).toBeVisible();
  });

  test("settings: after switching identity, the screen shows and edits the NEW identity's settings", async ({
    page,
    isMobile,
  }) => {
    test.skip(isMobile, "the settings identity switcher is desktop-only");
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");
    await openAccountSettings(page);
    const lastBackup = page.locator(".fm-row-set", { hasText: "Last backup" });
    const signature = page.locator(".fm-row-set", { hasText: "Signature" }).locator("textarea");
    const autoSign = page
      .locator(".fm-row-set", { hasText: "Append signature to new messages" })
      .locator('[role="switch"]');
    const switchTo = async (alias: string) => {
      await page.locator('[data-testid="fm-settings-ident-switcher"]').click();
      await page.getByRole("option", { name: new RegExp(alias) }).click();
      await expect(page.locator(".fm-set-ident-name")).toHaveText(alias);
    };

    // address1: backed up, with a signature.
    await page.locator('[data-testid="fm-settings-backup"]').click();
    await page.locator('[data-testid="fm-backup-saved"]').click();
    await expect(page.getByText(NOT_BACKED_UP)).toHaveCount(0);
    await signature.fill("signed, address1");
    const aBackup = await lastBackup.innerText();
    expect(aBackup).not.toContain("Never");

    // address2 shows ITS state: not backed up, no signature.
    await switchTo("address2");
    await expect(page.getByText(NOT_BACKED_UP)).toBeVisible();
    await expect(lastBackup).toContainText("Never");
    await expect(signature).toHaveValue("");

    // An edit on address2 must not copy address1's record onto it.
    const before = await autoSign.getAttribute("aria-checked");
    await autoSign.click();
    await expect(autoSign).not.toHaveAttribute("aria-checked", before!);
    await expect(page.getByText(NOT_BACKED_UP)).toBeVisible();
    await expect(lastBackup).toContainText("Never");
    await expect(signature).toHaveValue("");

    // address1 is unchanged by any of that.
    await switchTo("address1");
    await expect(signature).toHaveValue("signed, address1");
    await expect(page.getByText(NOT_BACKED_UP)).toHaveCount(0);
    expect(await lastBackup.innerText()).toBe(aBackup);
  });
});

// The gateway serves the app inside an iframe and relays clipboard writes
// and downloads for it. Those messages carry the private key, so they must
// be addressed to the gateway's origin, never "*". A stand-in shell page
// records what the app frame posts to it.
test.describe("Gateway shell relays (#349)", () => {
  function shellPage(appUrl: string): string {
    return `<!doctype html><html><body style="margin:0">
<iframe id="app" src="${appUrl}" style="width:100vw;height:100vh;border:0"></iframe>
<script>
  window.__msgs = [];
  window.addEventListener("message", (e) => {
    // Same acceptance rule as freenet-core's shell_bridge.js.
    if (e.source !== document.getElementById("app").contentWindow) return;
    window.__msgs.push(e.data);
  });
</script></body></html>`;
  }

  async function openBackupInFrame(page: Page) {
    const app = page.frameLocator("iframe#app");
    await app.locator(".brand-name").first().waitFor({ timeout: 60_000 });
    await app
      .locator('[data-testid="fm-id-row"][data-alias="address1"] [data-testid="fm-id-backup"]')
      .click();
    return app.locator('[data-testid="fm-backup-panel"]');
  }

  test("a same-origin shell receives the clipboard and download relays", async ({
    page,
    baseURL,
  }) => {
    await breakLocalClipboard(page);
    const origin = new URL(baseURL!).origin;
    await page.route(`${origin}/__shell`, (route) =>
      route.fulfill({ contentType: "text/html", body: shellPage(`${origin}/`) }),
    );
    await page.goto(`${origin}/__shell`);
    const panel = await openBackupInFrame(page);

    await panel.locator('[data-testid="fm-backup-copy"]').click();
    // The shell can't confirm, and the panel says so.
    await expect(panel.locator('[data-testid="fm-backup-status"]')).toContainText(
      "Sent to your clipboard through Freenet",
    );
    await expect
      .poll(() =>
        page.evaluate(() =>
          (window as unknown as { __msgs: Array<Record<string, unknown>> }).__msgs.map(
            (m) => `${m.type}:${String(m.text ?? m.mimeType ?? "").slice(0, 12)}`,
          ),
        ),
      )
      .toContain("clipboard:fmail-key-1:");

    await panel.locator('[data-testid="fm-backup-download"]').click();
    await expect
      .poll(() =>
        page.evaluate(() =>
          (window as unknown as { __msgs: Array<Record<string, unknown>> }).__msgs.map(
            (m) => `${m.type}:${String(m.mimeType ?? "")}`,
          ),
        ),
      )
      .toContain("download:text/plain");
    // A relayed download can't be confirmed, so the panel doesn't claim it.
    const status = panel.locator('[data-testid="fm-backup-status"]');
    await expect(status).toContainText("Asked Freenet to save freenet-identity-address1.txt");
    await expect(status).not.toContainText("Downloading");
  });

  test("a shell on another origin receives nothing", async ({ page, baseURL }) => {
    await breakLocalClipboard(page);
    const devOrigin = new URL(baseURL!).origin;
    // Serve the app from a different origin (redirected to the dev server),
    // so the framing page is NOT the app's gateway. Chromium refuses to
    // frame a second loopback origin directly, hence the redirect.
    //
    // `continue` with a new URL is invisible to the page (the frame keeps
    // the app.test origin) and the browser fetches the body itself. Do not
    // proxy it through route.fetch + route.fulfill instead: that carries
    // every body over Playwright's connection to the browser, and a dev
    // build's WASM (84 MB with the default dev debuginfo) closes the browser.
    const appOrigin = "http://app.test";
    await page.route(`${appOrigin}/**`, (route) =>
      route.continue({ url: route.request().url().replace(appOrigin, devOrigin) }),
    );
    await page.route(`${devOrigin}/__shell`, (route) =>
      route.fulfill({ contentType: "text/html", body: shellPage(`${appOrigin}/`) }),
    );
    await page.goto(`${devOrigin}/__shell`);
    const panel = await openBackupInFrame(page);

    await panel.locator('[data-testid="fm-backup-copy"]').click();
    await expect(panel.locator('[data-testid="fm-backup-status"]')).toContainText(
      "Sent to your clipboard through Freenet",
    );
    await panel.locator('[data-testid="fm-backup-download"]').click();
    // Positive control instead of a sleep: messages from one window are
    // delivered in order, so once a marker the app frame posts AFTER the
    // relays has arrived, any relay that was going to arrive already has.
    const appFrame = page.frames().find((f) => f.url().startsWith(appOrigin))!;
    await appFrame.evaluate(() => window.parent.postMessage({ __marker: true }, "*"));
    await expect
      .poll(() =>
        page.evaluate(
          () =>
            (window as unknown as { __msgs: Array<Record<string, unknown>> }).__msgs.length,
        ),
      )
      .toBe(1);
    expect(
      await page.evaluate(
        () =>
          (window as unknown as { __msgs: Array<Record<string, unknown>> }).__msgs[0]
            .__marker,
      ),
    ).toBe(true);
  });
});

// Sent (issue #47/47b). Offline mode talks to a stubbed delegate path; the
// UI's optimistic local snapshot is what these tests observe. Real-node
// delegate roundtrip is tracked in the 47a-coverage-gap follow-up.
test.describe("Sent folder (#47b)", () => {
  test("Send populates Sent; click renders detail panel", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    await openCompose(page);
    await fillCompose(page, "address2", "sent subject", "sent body");
    await Promise.all([
      page
        .locator('[data-testid="fm-compose-sheet"]')
        .waitFor({ state: "detached", timeout: 10_000 }),
      clickSend(page),
    ]);

    await openNav(page);
    await page.locator('[data-testid="fm-folder-sent"]').click();
    const card = page.locator('[data-testid="fm-sent-card"]').first();
    await expect(card).toBeVisible();
    await expect(card.locator(".msg-sender")).toContainText("address2");
    await expect(card.locator(".msg-subj")).toContainText("sent subject");

    await card.click();
    await expect(page.locator(".detail-subj")).toContainText("sent subject");
    await expect(page.locator('[data-testid="fm-sent-body"]')).toContainText(
      "sent body",
    );
    // Element is rendered (text checked) — visibility is viewport-dependent
    // on mobile-chrome where detail-col sits below the fold.
    await expect(page.locator('[data-testid="fm-sent-fingerprint"]')).toHaveCount(1);
  });

  test("Sent count badge reflects sent messages", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    const sentBtn = page.locator('[data-testid="fm-folder-sent"]');
    await expect(sentBtn.locator(".count")).toHaveText("");

    await openCompose(page);
    await fillCompose(page, "address2", "first", "body");
    await Promise.all([
      page
        .locator('[data-testid="fm-compose-sheet"]')
        .waitFor({ state: "detached", timeout: 10_000 }),
      clickSend(page),
    ]);

    await expect(sentBtn.locator(".count")).toHaveText("1");
  });

  test("Reply prefills recipient + Re: subject", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    await openCompose(page);
    await fillCompose(page, "address2", "original", "hello");
    await Promise.all([
      page
        .locator('[data-testid="fm-compose-sheet"]')
        .waitFor({ state: "detached", timeout: 10_000 }),
      clickSend(page),
    ]);

    await openNav(page);
    await page.locator('[data-testid="fm-folder-sent"]').click();
    await page.locator('[data-testid="fm-sent-card"]').first().click();
    // Mobile viewports stack columns and the message list overlays the
    // detail toolbar — the native click event is intercepted by the list-col
    // pointer surface even with `force: true`. dispatchEvent fires the
    // synthetic click directly on the button, which Dioxus's event delegator
    // picks up regardless of layout.
    await page.locator('[data-testid="fm-sent-reply"]').dispatchEvent("click");

    const sheet = page.locator('[data-testid="fm-compose-sheet"]');
    await sheet.waitFor({ timeout: 5_000 });
    await expect(sheet.locator('input[placeholder="alias or address"]')).toHaveValue(
      "address2",
    );
    await expect(sheet.locator('input[placeholder="subject"]')).toHaveValue(
      "Re: original",
    );
    // #270: the reply rework replaced the "> "-prefixed body quote with a
    // STRUCTURED quoted_excerpt that rides on the outgoing message (not the
    // textarea). The body now starts EMPTY — assert no legacy "> " hack.
    const body = await sheet.locator("textarea.sheet-textarea").inputValue();
    expect(body).toBe("");
    expect(body).not.toContain("> ");
  });

  test("Forward prefills blank recipient + Fwd: subject + verbatim body", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    await openCompose(page);
    await fillCompose(page, "address2", "fwd-me", "first line\nsecond line");
    await Promise.all([
      page
        .locator('[data-testid="fm-compose-sheet"]')
        .waitFor({ state: "detached", timeout: 10_000 }),
      clickSend(page),
    ]);

    await openNav(page);
    await page.locator('[data-testid="fm-folder-sent"]').click();
    await page.locator('[data-testid="fm-sent-card"]').first().click();
    await page.locator('[data-testid="fm-sent-forward"]').dispatchEvent("click");

    const sheet = page.locator('[data-testid="fm-compose-sheet"]');
    await sheet.waitFor({ timeout: 5_000 });
    await expect(sheet.locator('input[placeholder="alias or address"]')).toHaveValue("");
    await expect(sheet.locator('input[placeholder="subject"]')).toHaveValue(
      "Fwd: fwd-me",
    );
    // #270: a forward starts a NEW conversation and keeps the original body
    // VERBATIM (ui/src/app.rs::OpenSentMessage forward_prefill) — no more
    // "> "-prefixed quoting.
    await expect(sheet.locator("textarea.sheet-textarea")).toHaveValue(
      "first line\nsecond line",
    );
  });

  test("Resend prefills identical recipient/subject/body", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    await openCompose(page);
    await fillCompose(page, "address2", "resend-me", "again");
    await Promise.all([
      page
        .locator('[data-testid="fm-compose-sheet"]')
        .waitFor({ state: "detached", timeout: 10_000 }),
      clickSend(page),
    ]);

    await openNav(page);
    await page.locator('[data-testid="fm-folder-sent"]').click();
    await page.locator('[data-testid="fm-sent-card"]').first().click();
    await page.locator('[data-testid="fm-sent-resend"]').dispatchEvent("click");

    const sheet = page.locator('[data-testid="fm-compose-sheet"]');
    await sheet.waitFor({ timeout: 5_000 });
    await expect(sheet.locator('input[placeholder="alias or address"]')).toHaveValue(
      "address2",
    );
    await expect(sheet.locator('input[placeholder="subject"]')).toHaveValue(
      "resend-me",
    );
    await expect(sheet.locator("textarea.sheet-textarea")).toHaveValue("again");
  });
});

// Issue #32 — rename own identity. Delete+create with same key at the
// UI layer. Offline mode handles the action by relabelling ALIASES;
// the use-node delegate round-trip is exercised by live-state.spec.ts.
test.describe("Rename identity (#32)", () => {
  test("renames an id-row in place and surfaces the new alias", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    const row = page.locator('[data-testid="fm-id-row"][data-alias="address2"]');
    await row.locator('[data-testid="fm-id-rename"]').click();

    const input = page.locator('[data-testid="fm-rename-input"]');
    await input.waitFor({ timeout: 5_000 });
    await input.fill("workmate");

    await page.locator('[data-testid="fm-rename-submit"]').click();

    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="workmate"]'),
    ).toBeVisible({ timeout: 5_000 });
    // Old alias is gone.
    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="address2"]'),
    ).toHaveCount(0);
  });

  test("refuses to rename to an alias that already exists", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    const row = page.locator('[data-testid="fm-id-row"][data-alias="address1"]');
    await row.locator('[data-testid="fm-id-rename"]').click();

    const input = page.locator('[data-testid="fm-rename-input"]');
    await input.waitFor({ timeout: 5_000 });
    await input.fill("address2");

    await page.locator('[data-testid="fm-rename-submit"]').click();

    // Inline error surfaces; the row keeps its original data-alias and
    // the editor stays open.
    await expect(page.getByText(/already in use/)).toBeVisible({
      timeout: 5_000,
    });
    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="address1"]'),
    ).toBeVisible();
  });
});

// Delete own identity (offline branch). Online use-node branch round-trips
// through the mail delegate; no real-node test deletes an identity yet.
test.describe("Delete identity", () => {
  test("deletes an id-row after confirming the alias verbatim", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    const row = page.locator('[data-testid="fm-id-row"][data-alias="address2"]');
    await expect(row).toBeVisible();
    await row.locator('[data-testid="fm-id-delete"]').click();

    const input = page.locator('[data-testid="fm-delete-confirm-input"]');
    await input.waitFor({ timeout: 5_000 });
    await input.fill("address2");

    await page.locator('[data-testid="fm-delete-confirm-submit"]').click();

    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="address2"]'),
    ).toHaveCount(0, { timeout: 5_000 });
    // address1 stays.
    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="address1"]'),
    ).toBeVisible();
  });

  test("refuses to delete without the alias typed verbatim", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    const row = page.locator('[data-testid="fm-id-row"][data-alias="address1"]');
    await row.locator('[data-testid="fm-id-delete"]').click();

    const input = page.locator('[data-testid="fm-delete-confirm-input"]');
    await input.waitFor({ timeout: 5_000 });
    await input.fill("wrong-alias");

    await page.locator('[data-testid="fm-delete-confirm-submit"]').click();

    await expect(page.getByText(/Type the alias exactly/)).toBeVisible({
      timeout: 5_000,
    });
    // Row still there.
    await expect(
      page.locator('[data-testid="fm-id-row"][data-alias="address1"]'),
    ).toBeVisible();
  });
});

// Archive (issue #47/47c). Archive splits from Delete: Archive stashes the
// message locally and removes it from the inbox contract; Delete only
// removes (no local trace). Re-PUT-on-unarchive lands in #60.
test.describe("Archive folder (#47c)", () => {
  test("Archive moves message from Inbox to Archive folder", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    // #270: inbox rows are thread groups. Use the STANDALONE row id=3
    // ("Welcome to the offline preview") — a one-message conversation —
    // so archiving its sole row empties the conversation and removes the
    // top-level row, matching the original single-message semantics.
    await page.locator("#email-inbox-accessor-3").click();
    const container = page.locator('[data-testid="fm-thread-container"]');
    await container.waitFor({ state: "attached", timeout: 10_000 });
    await expect(container.locator(".ft-subj")).toContainText(
      "Welcome to the offline preview",
    );

    // Archive the single thread row via its per-row Archive action (#270
    // BLOCKER-1). dispatchEvent fires the synthetic click directly so a
    // stacked list-col on mobile viewports can't intercept it.
    const row = container.locator(
      '[data-testid="fm-thread-row"][data-msg-id="3"]',
    );
    await row.locator('[data-testid="fm-archive"]').dispatchEvent("click");

    // Inbox no longer shows the row (removing the sole member empties the
    // conversation → returns to the list, group row gone).
    await expect(page.locator("#email-inbox-accessor-3")).toHaveCount(0);

    // Archive folder shows the row.
    await openNav(page);
    await page.locator('[data-testid="fm-folder-archive"]').click();
    const card = page.locator('[data-testid="fm-archive-card"]').first();
    await expect(card).toBeVisible();
    await expect(card.locator(".msg-subj")).toContainText(
      "Welcome to the offline preview",
    );

    await card.click();
    await expect(page.locator(".detail-subj")).toContainText(
      "Welcome to the offline preview",
    );
    // Unarchive button is intentionally hidden (not just disabled)
    // until #60 lands — the dead affordance was confusing per user
    // feedback. Assert it's absent rather than disabled.
    const unarchive = page.locator('[data-testid="fm-archive-unarchive"]');
    await expect(unarchive).toHaveCount(0);
  });

  test("Delete from Inbox does not produce an Archive entry", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    // Standalone row id=4 ("Your weekly digest") — delete its sole row.
    await page.locator("#email-inbox-accessor-4").click();
    const container = page.locator('[data-testid="fm-thread-container"]');
    await container.waitFor({ state: "attached", timeout: 10_000 });
    await container
      .locator('[data-testid="fm-thread-row"][data-msg-id="4"]')
      .locator('[data-testid="fm-delete"]')
      .dispatchEvent("click");

    await expect(page.locator("#email-inbox-accessor-4")).toHaveCount(0);

    await openNav(page);
    await page.locator('[data-testid="fm-folder-archive"]').click();
    await expect(page.locator('[data-testid="fm-archive-card"]')).toHaveCount(0);
  });

  test("Archive count badge reflects archived rows", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    const archiveBtn = page.locator('[data-testid="fm-folder-archive"]');
    await expect(archiveBtn.locator(".count")).toHaveText("");

    // Archive the standalone "Your weekly digest" (id=4).
    await page.locator("#email-inbox-accessor-4").click();
    const container = page.locator('[data-testid="fm-thread-container"]');
    await container.waitFor({ state: "attached", timeout: 10_000 });
    await container
      .locator('[data-testid="fm-thread-row"][data-msg-id="4"]')
      .locator('[data-testid="fm-archive"]')
      .dispatchEvent("click");

    await expect(archiveBtn.locator(".count")).toHaveText("1");
  });

  test("archiving one message in a conversation drops the thread count", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    // The seeded "Lunch tomorrow?" conversation (root_id=0) has 3 members.
    const group = page
      .locator('[data-testid="fm-thread-group"]')
      .filter({ hasText: "Lunch tomorrow?" });
    await expect(group.locator(".ft-count")).toHaveText("3");

    await page.locator("#email-inbox-accessor-0").click();
    const container = page.locator('[data-testid="fm-thread-container"]');
    await container.waitFor({ state: "attached", timeout: 10_000 });
    await expect(
      container.locator('[data-testid="fm-thread-row"]'),
    ).toHaveCount(3);

    // Archive the leaf reply (id=2). It's NOT the root, and members remain,
    // so the detail re-opens the now-smaller thread instead of bouncing to
    // the list. The thread row count drops 3 → 2.
    await container
      .locator('[data-testid="fm-thread-row"][data-msg-id="2"]')
      .locator('[data-testid="fm-archive"]')
      .dispatchEvent("click");
    await expect(
      container.locator('[data-testid="fm-thread-row"]'),
    ).toHaveCount(2);

    // Back at the list the conversation's count badge has dropped to 2.
    await expect(group.locator(".ft-count")).toHaveText("2");

    // The archived reply landed in Archive.
    await openNav(page);
    await page.locator('[data-testid="fm-folder-archive"]').click();
    await expect(
      page.locator('[data-testid="fm-archive-card"]'),
    ).toHaveCount(1);
  });

  test("deleting one message in a conversation drops the thread count", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    const group = page
      .locator('[data-testid="fm-thread-group"]')
      .filter({ hasText: "Lunch tomorrow?" });
    await expect(group.locator(".ft-count")).toHaveText("3");

    await page.locator("#email-inbox-accessor-0").click();
    const container = page.locator('[data-testid="fm-thread-container"]');
    await container.waitFor({ state: "attached", timeout: 10_000 });

    // Delete the mid reply (id=1) — a non-root member; the thread stays open.
    await container
      .locator('[data-testid="fm-thread-row"][data-msg-id="1"]')
      .locator('[data-testid="fm-delete"]')
      .dispatchEvent("click");
    await expect(
      container.locator('[data-testid="fm-thread-row"]'),
    ).toHaveCount(2);
    await expect(group.locator(".ft-count")).toHaveText("2");

    // Delete leaves no Archive trace.
    await openNav(page);
    await page.locator('[data-testid="fm-folder-archive"]').click();
    await expect(
      page.locator('[data-testid="fm-archive-card"]'),
    ).toHaveCount(0);
  });

  test("Delete on archived row removes it from Archive too", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    // Archive the standalone "Welcome…" (id=3), then delete it in Archive.
    await page.locator("#email-inbox-accessor-3").click();
    const container = page.locator('[data-testid="fm-thread-container"]');
    await container.waitFor({ state: "attached", timeout: 10_000 });
    await container
      .locator('[data-testid="fm-thread-row"][data-msg-id="3"]')
      .locator('[data-testid="fm-archive"]')
      .dispatchEvent("click");

    await openNav(page);
    await page.locator('[data-testid="fm-folder-archive"]').click();
    await page.locator('[data-testid="fm-archive-card"]').first().click();
    await page.locator('[data-testid="fm-archive-delete"]').dispatchEvent("click");

    await expect(page.locator('[data-testid="fm-archive-card"]')).toHaveCount(0);
  });
});

test.describe("Message timestamps (#49)", () => {
  // The example messages are dated minutes before now, so in the first minutes
  // of a day they fall on yesterday. Pin the clock to midday, in one time zone.
  test.use({ timezoneId: "UTC" });
  test.beforeEach(async ({ page }) => {
    await page.clock.setFixedTime(
      new Date(process.env.TIMESTAMPS_TEST_NOW ?? "2026-06-15T12:00:00Z"),
    );
  });

  test("inbox cards show timestamps and sort newest-first", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    const times = page.locator('[data-testid="fm-msg-time"]');
    // #270: address1's 5 example messages collapse into 3 inbox rows (the
    // "Lunch tomorrow?" conversation + 2 standalone), each row carrying one
    // `fm-msg-time` on its `.ft-group-time`.
    await expect(times).toHaveCount(3);
    // First one (~15min ago) is rendered as `H:MM`, contains a colon.
    await expect(times.first()).toContainText(":");

    // Newest-first sort over the grouped rows (`fm-thread-group`, keyed by
    // root_id via data-msg-id). Each group sorts by its NEWEST member:
    //   id=3 "Welcome…"        ~15min ago   (newest)
    //   id=0 "Lunch…" thread   newest member id=2, ~26h ago
    //   id=4 "Your weekly…"    ~4 days ago  (oldest)
    // So the DOM order of root ids is 3, 0, 4.
    const idAttrs = await page
      .locator('[data-testid="fm-thread-group"]')
      .evaluateAll((els) => els.map((e) => e.getAttribute("data-msg-id")));
    expect(idAttrs.indexOf("3")).toBeLessThan(idAttrs.indexOf("0"));
    expect(idAttrs.indexOf("0")).toBeLessThan(idAttrs.indexOf("4"));
  });

  test("thread row shows a per-message timestamp", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    // #270: the threaded detail has no single `fm-detail-time` header; each
    // message row carries its own short timestamp (`.ft-msg-time`, which is
    // also the Nested expand control `fm-thread-expand`). Open the recent
    // standalone "Welcome…" (id=3, ~15min ago) — its short time is H:MM.
    await page.locator("#email-inbox-accessor-3").click();
    const container = page.locator('[data-testid="fm-thread-container"]');
    await container.waitFor({ state: "attached", timeout: 10_000 });

    const rowTime = container
      .locator('[data-testid="fm-thread-row"][data-msg-id="3"]')
      .locator('[data-testid="fm-thread-expand"]');
    await expect(rowTime).toHaveCount(1);
    // Today → rendered as `H:MM`, so it contains a colon.
    await expect(rowTime).toContainText(/\d{1,2}:\d{2}/);
  });
});

test.describe("Sender trust badge (#51)", () => {
  test("thread row shows a per-message trust pill for incoming message", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");
    await page.locator("#email-inbox-accessor-0").click();

    // #270: the threaded detail surfaces trust per message via the `.ft-pill`
    // (ui/src/app.rs::thread_pill) instead of the single-message header's
    // `fm-detail-verif`. example-data messages are unsigned (no real send
    // path), so the pill reads "unsigned".
    const container = page.locator('[data-testid="fm-thread-container"]');
    await container.waitFor({ state: "attached", timeout: 10_000 });
    const pills = container.locator(".ft-pill");
    // Presence + content (the detail-col collapses to zero-size on mobile).
    await expect(pills.first()).toContainText("unsigned");
  });

  test("compose sheet shows 'Sending as: <fingerprint>' label", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");
    await openNav(page);
    await page.locator('[data-testid="fm-compose-btn"]').click();

    const label = page.locator('[data-testid="fm-compose-sending-as"]');
    await expect(label).toHaveCount(1);
    // "Sending as: <three-word fingerprint>".
    await expect(label).toHaveText(/^Sending as: [a-z]+-[a-z]+-[a-z]+$/);
    // Tooltip exposes the full six-word fingerprint.
    await expect(label).toHaveAttribute(
      "title",
      /^[a-z]+-[a-z]+-[a-z]+-[a-z]+-[a-z]+-[a-z]+$/,
    );
  });
});

test.describe("Sidebar fingerprint (#48)", () => {
  test("sidebar shows three-word fingerprint for active identity", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    const fp = page.locator('[data-testid="fm-sidebar-fingerprint"]');
    await expect(fp).toHaveCount(1);
    // Three BIP-39 words joined by `-`, lowercase a-z only.
    await expect(fp).toHaveText(/^[a-z]+-[a-z]+-[a-z]+$/);
    // Hover tooltip carries the full six-word fingerprint.
    await expect(fp).toHaveAttribute(
      "title",
      /^[a-z]+-[a-z]+-[a-z]+-[a-z]+-[a-z]+-[a-z]+$/,
    );
  });

  test("fingerprint changes when switching identities", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    const fp = page.locator('[data-testid="fm-sidebar-fingerprint"]');
    const fpA = await fp.textContent();

    await openNav(page);
    await page.locator('[data-testid="fm-logout"]').click();
    await selectIdentity(page, "address2");

    const fpB = await fp.textContent();
    expect(fpA).not.toEqual(fpB);
  });
});

// Issue #58 — per-message delivery ack from the inbox contract. The
// offline build (`example-data,no-sync`) has no async ack signal, so
// the UI sets `Delivered` synchronously. These tests guard the offline
// happy path; the use-node Pending → Delivered/Failed transitions are
// driven by the api.rs UpdateResponse handler and exercised in
// live-node.spec.ts (the v0.2.x way of sending). What a release says after a
// send is checked in inbox-v2-live.spec.ts.
test.describe("Sent delivery state (#58)", () => {
  test("offline send marks the Sent row Delivered", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    await openCompose(page);
    await fillCompose(page, "address2", "delivered subj", "delivered body");
    await Promise.all([
      page
        .locator('[data-testid="fm-compose-sheet"]')
        .waitFor({ state: "detached", timeout: 10_000 }),
      clickSend(page),
    ]);

    await openNav(page);
    await page.locator('[data-testid="fm-folder-sent"]').click();
    const card = page.locator('[data-testid="fm-sent-card"]').first();
    await expect(card).toBeVisible();
    await expect(card).toHaveAttribute("data-delivery-state", "Delivered");
    // Delivered is the happy path → no badge rendered.
    await expect(card.locator(".badge-pending")).toHaveCount(0);
    await expect(card.locator(".badge-failed")).toHaveCount(0);

    await card.click();
    await expect(page.locator('[data-testid="fm-sent-delivery"]')).toContainText(
      "delivered",
    );
  });
});

// ── bs58 inbox address as the wire format (#249) ──────────────────────────────
//
// Post-#249 ContactCard collapses to the bare bs58 ContractInstanceId. The
// recipient's anti-flood policy is no longer on the card — it lives on the
// inbox state itself (`Inbox::settings.minimum_tier` + `max_age_secs`), so
// the sender reads it back at import time via the inbox-state Get.

test.describe("ContactCard #249 — bs58 wire format", () => {
  test("bs58 inbox address imports successfully", async ({ page }) => {
    await page.goto("/");
    await waitForApp(page);

    const contactCard = "9Z2RVTGgN3KX31fL6gp17hAjQXfRkx1cAcPwgkLh8WSY";

    await page.locator('[data-testid="fm-contact-import"]').click();
    const importModal = page.locator('[data-testid="fm-import-contact-modal"]');
    await importModal.waitFor({ timeout: 5_000 });

    await importModal.locator("textarea").fill(contactCard);

    const fingerprintPanel = page.locator('[data-testid="fm-import-fp"]');
    await expect(fingerprintPanel).toBeVisible({ timeout: 5_000 });

    await page
      .locator('input[placeholder="e.g. Alice (work)"]')
      .fill("bs58-contact");
    await page.locator('[data-testid="fm-import-submit"]').click();

    const contactRow = page.locator(
      '[data-testid="contact-row"][data-alias="bs58-contact"]',
    );
    await expect(contactRow).toBeVisible({ timeout: 5_000 });
  });

  test("invalid bs58 input is rejected with no fingerprint panel", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    await page.locator('[data-testid="fm-contact-import"]').click();
    const importModal = page.locator('[data-testid="fm-import-contact-modal"]');
    await importModal.waitFor({ timeout: 5_000 });
    // 0/O/I/l are excluded from the bs58 alphabet; whitespace too.
    await importModal.locator("textarea").fill("not a real address");

    // Fingerprint panel must NOT render (decoder rejected the address).
    await expect(page.locator('[data-testid="fm-import-fp"]')).toHaveCount(0);
  });
});

// ── Regression: #158 — contact modals dead inside inbox ──────────────────────
//
// Before the fix the ImportContact / ShareContact / SharePending signals were
// provided only by the login pane (IdentifiersList). Once the user logged in
// the login pane unmounted, taking the signal providers with it.  Any attempt
// to open a modal from Settings → Contacts inside the inbox would silently
// no-op because `use_context` found no provider.
//
// The fix lifts the three signals to the app() root so they survive the
// login → inbox transition.  These tests guard the regression path:
//   1. enter the inbox (signals survive the mount transition)
//   2. open Settings → Contacts via the sidebar button
//   3. click Import… → ImportContactForm modal must appear
//   4. close modal, click Share my card → ShareContactModal must appear
//
// A separate pair of tests confirms the same modals still open from the
// pre-login screen (IdentifiersList) so we don't regress the original flow.
test.describe("Regression #158: contact modals mount inside inbox", () => {
  // The regression we guard against is `modal silently fails to open` —
  // i.e. the trigger button no-ops because `use_context` finds no
  // provider after the login → inbox mount transition. Asserting the
  // modal becomes visible is sufficient to prove the fix; we do not
  // bother dismissing it (`.modal-x` clicks are layout-flaky on the
  // mobile-chrome profile because narrow viewports stack columns and
  // background elements intercept pointer events — see how
  // `fm-archive` etc. rely on `dispatchEvent('click')`).
  test("Import… button inside inbox opens ImportContactForm modal", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    // Open Settings → Contacts via the sidebar button.
    await openNav(page);
    await page.locator('[data-testid="fm-sidebar-contacts"]').click();
    await page
      .locator('[data-testid="fm-settings-shell"]')
      .waitFor({ timeout: 5_000 });

    // Click the Import… button that lives inside the Contacts settings screen.
    await page.locator('[data-testid="fm-contacts-import-btn"]').click();

    // The modal must appear — before the fix this was a silent no-op.
    const importModal = page.locator('[data-testid="fm-import-contact-modal"]');
    await expect(importModal).toBeVisible({ timeout: 5_000 });
  });

  test("Share my card button inside inbox opens ShareContactModal", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);
    await selectIdentity(page, "address1");

    // Open Settings → Contacts via the sidebar button.
    await openNav(page);
    await page.locator('[data-testid="fm-sidebar-contacts"]').click();
    await page
      .locator('[data-testid="fm-settings-shell"]')
      .waitFor({ timeout: 5_000 });

    // Click the Share my card button inside the Contacts settings screen.
    await page.locator('[data-testid="fm-contacts-share-btn"]').click();

    // The modal must appear — before the fix this was a silent no-op.
    const shareModal = page.locator('[data-testid="fm-share-modal"]');
    await expect(shareModal).toBeVisible({ timeout: 5_000 });

    // The address "Add a contact" takes, not the v0.2.x one.
    await expect(shareModal.locator(".token-block")).toHaveText(
      /^address1@[1-9A-HJ-NP-Za-km-z]{36}$/,
    );
  });

  // Confirm the pre-login flows that triggered these modals from the
  // identity list are still intact after the signal lift.
  test("Import… button on login pane still opens ImportContactForm modal", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    // Pre-login: fm-contact-import is the import trigger on the identity list.
    await page.locator('[data-testid="fm-contact-import"]').click();
    const importModal = page.locator('[data-testid="fm-import-contact-modal"]');
    await expect(importModal).toBeVisible({ timeout: 5_000 });
  });

  test("Share button on identity row still opens ShareContactModal", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    // Pre-login: fm-id-share on an identity row triggers the share modal.
    await page
      .locator(
        '[data-testid="fm-id-row"][data-alias="address1"] [data-testid="fm-id-share"]',
      )
      .click();
    const shareModal = page.locator('[data-testid="fm-share-modal"]');
    await expect(shareModal).toBeVisible({ timeout: 5_000 });
  });
});
