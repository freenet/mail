import { test, expect, Page, Locator } from "@playwright/test";
import { APP_NAME } from "./app-name";

// Guards freenet/mail#391:
// - Keyboard-focusable and Enter/Space-activatable message rows (<article>) + screen-reader unread cues
// - Keyboard-operable <button> nested thread expander with aria-expanded + dynamic aria-label
// - Dialog ARIA (role="dialog", aria-modal="true", aria-labelledby), wrap-boundary Tab/Shift+Tab focus trap,
//   Escape dismissal (including stacked dialogs, popovers, & autocomplete-first Escape), and focus restoration
// - Off-screen mobile drawer excluded from Tab order when closed (visibility: hidden on <=768px)
//   and Escape-dismissible from both the hamburger trigger and inside the drawer
// - Landmarks (<header>, <main>, named <nav>), heading hierarchy (h1 -> h2), inline role="alert"/"status",
//   and permanently mounted sibling polite/assertive toast live-region containers.

async function waitForApp(page: Page) {
  await page
    .locator('.brand-name, [data-testid="fm-app"]')
    .first()
    .waitFor({ timeout: 60_000 });
  await expect(page.locator(".brand-name").first()).toContainText(APP_NAME);
}

async function openNav(page: Page) {
  const burger = page.locator('[data-testid="fm-hamburger"]');
  if (await burger.isVisible().catch(() => false)) {
    await burger.click();
    await page.locator('[data-testid="fm-compose-btn"]').waitFor({ state: "visible" });
  }
}

async function expectDialogSemantics(dialog: Locator, expectedTitle: RegExp | string) {
  await expect(dialog).toBeVisible({ timeout: 5_000 });
  await expect(dialog).toHaveAttribute("role", "dialog");
  await expect(dialog).toHaveAttribute("aria-modal", "true");
  const labelledBy = await dialog.getAttribute("aria-labelledby");
  expect(labelledBy, "dialog must have non-empty aria-labelledby").toBeTruthy();
  const titleEl = dialog.locator(`#${labelledBy}`);
  await expect(titleEl).toHaveCount(1);
  await expect(titleEl).toContainText(expectedTitle);
}

async function expectFocusTrappedInDialog(page: Page, dialog: Locator) {
  // 1. Focus enters the dialog on mount.
  await expect
    .poll(
      () =>
        dialog.evaluate((dlg) => {
          const active = document.activeElement;
          return !!active && dlg.contains(active);
        }),
      { message: "focus should enter the dialog on open" },
    )
    .toBe(true);

  // 2. Locate the first and last rendered focusable controls in the dialog (using
  // the exact same ancestor-display and collapsed-<details> rules as modal_a11y.rs)
  // and prove BOTH wrap boundaries directly (last + Tab -> first, first + Shift+Tab -> last).
  const queryScript = (dlg: Element, action: "focus-last" | "is-first" | "is-last") => {
    const sel =
      'button:not([disabled]), a[href], summary, input:not([disabled]):not([type="hidden"]), textarea:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';
    const isRendered = (el: HTMLElement) => {
      if (el.tabIndex < 0 || el.hidden || el.getAttribute("aria-hidden") === "true") return false;
      if (el.closest("[inert], [hidden]")) return false;
      const cs = getComputedStyle(el);
      if (cs.display === "none" || cs.visibility === "hidden" || cs.visibility === "collapse") return false;
      let prev: Element = el;
      let cur = prev.parentElement;
      while (cur) {
        if (getComputedStyle(cur).display === "none") return false;
        if (cur.tagName === "DETAILS" && !cur.hasAttribute("open") && prev.tagName !== "SUMMARY") return false;
        prev = cur;
        cur = prev.parentElement;
      }
      return true;
    };
    const all = Array.from(dlg.querySelectorAll<HTMLElement>(sel)).filter(isRendered);
    if (action === "focus-last") {
      if (all.length < 2) return { count: all.length, ok: false };
      all[all.length - 1].focus();
      return { count: all.length, ok: document.activeElement === all[all.length - 1] };
    }
    if (action === "is-first") {
      return { count: all.length, ok: all.length >= 2 && document.activeElement === all[0] };
    }
    return { count: all.length, ok: all.length >= 2 && document.activeElement === all[all.length - 1] };
  };

  const focusedLast = await dialog.evaluate(queryScript, "focus-last" as const);
  expect(focusedLast.count, "dialog must expose at least 2 focusable controls").toBeGreaterThanOrEqual(2);
  expect(focusedLast.ok, "precondition: last focusable control must accept focus before Tab").toBe(true);

  await page.keyboard.press("Tab");
  const wrappedForward = await dialog.evaluate(queryScript, "is-first" as const);
  expect(wrappedForward.ok, "Tab on last control must wrap to first control inside dialog").toBe(true);

  await page.keyboard.press("Shift+Tab");
  const wrappedBackward = await dialog.evaluate(queryScript, "is-last" as const);
  expect(wrappedBackward.ok, "Shift+Tab on first control must wrap to last control inside dialog").toBe(true);
}

test.describe("Dialogs, keyboard message rows, mobile drawer, landmarks, and live regions (freenet/mail#391)", () => {
  test("pre-login landmarks, headings, inline alert errors, and dialog ARIA/focus-trap/Escape/restore", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    // 1. Pre-login landmarks and heading hierarchy.
    await expect(page.locator("header.topbar")).toHaveCount(1);
    await expect(page.locator("main.page")).toHaveCount(1);
    await expect(page.getByRole("heading", { level: 1, name: "Your identities" })).toBeVisible();
    await expect(page.getByRole("heading", { level: 2, name: "Contacts" })).toBeVisible();

    const row = page.locator('[data-testid="fm-id-row"][data-alias="address1"]');
    await expect(row).toBeVisible();

    // 2. Delete Identity modal: dialog ARIA, inline alert error, wrap trap, Escape + focus restore.
    const deleteBtn = row.locator('[data-testid="fm-id-delete"]');
    await deleteBtn.focus();
    await deleteBtn.click();
    const deleteDialog = page.locator('[role="dialog"]', { hasText: "Delete identity?" });
    await expectDialogSemantics(deleteDialog, "Delete identity?");
    await expectFocusTrappedInDialog(page, deleteDialog);
    await deleteDialog.locator('[data-testid="fm-delete-confirm-input"]').fill("wrong-name");
    await deleteDialog.locator('[data-testid="fm-delete-confirm-submit"]').click();
    await expect(deleteDialog.locator('[role="alert"]')).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(deleteDialog).toHaveCount(0);
    await expect(deleteBtn).toBeFocused();

    // 3. BackupKeyModal: dialog ARIA, wrap trap, Escape + focus restore.
    const backupBtn = row.locator('[data-testid="fm-id-backup"]');
    await backupBtn.focus();
    await backupBtn.click();
    const backupDialog = page.locator('[data-testid="fm-backup-modal"]');
    await expectDialogSemantics(backupDialog, /Back up address1/);
    await expectFocusTrappedInDialog(page, backupDialog);
    await page.keyboard.press("Escape");
    await expect(backupDialog).toHaveCount(0);
    await expect(backupBtn).toBeFocused();

    // 4. ShareContactModal: dialog ARIA, wrap trap, Escape + focus restore.
    const shareBtn = row.locator('[data-testid="fm-id-share"]');
    await shareBtn.focus();
    await shareBtn.click();
    const shareDialog = page.locator('[data-testid="fm-share-modal"]');
    await expectDialogSemantics(shareDialog, /Share address1/);
    await expectFocusTrappedInDialog(page, shareDialog);
    await page.keyboard.press("Escape");
    await expect(shareDialog).toHaveCount(0);
    await expect(shareBtn).toBeFocused();

    // 5. ImportContactForm: dialog ARIA, wrap trap, Escape + focus restore.
    const importBtn = page.locator('[data-testid="fm-contact-import"]');
    await importBtn.focus();
    await importBtn.click();
    const importDialog = page.locator('[data-testid="fm-import-contact-modal"]');
    await expectDialogSemantics(importDialog, "Import contact");
    await expectFocusTrappedInDialog(page, importDialog);
    await page.keyboard.press("Escape");
    await expect(importDialog).toHaveCount(0);
    await expect(importBtn).toBeFocused();

    // Import an unverified contact so we can test VerifyContactModal as well.
    await importBtn.click();
    await expect(importDialog).toBeVisible();
    await importDialog
      .getByRole("textbox", { name: "Inbox address" })
      .fill("5kKKaNuU8RXkbZH1J1pzkRRJiGqYJqFFR5rsTBHpAk2y");
    await importDialog
      .getByRole("textbox", { name: "Your local label (must be unique)" })
      .fill("dialog-a11y-contact");
    await importDialog.locator('[data-testid="fm-import-submit"]').click();
    await expect(importDialog).toHaveCount(0);

    // 6. VerifyContactModal: dialog ARIA, wrap trap, Escape + focus restore.
    const verifyRow = page.locator(
      '[data-testid="contact-row"][data-alias="dialog-a11y-contact"]',
    );
    await expect(verifyRow).toBeVisible({ timeout: 5_000 });
    const verifyBtn = verifyRow.locator('[data-testid="fm-contact-verify"]');
    await verifyBtn.focus();
    await verifyBtn.click();
    const verifyDialog = page.locator('[data-testid="fm-verify-contact-modal"]');
    await expectDialogSemantics(verifyDialog, "Mark contact verified");
    await expectFocusTrappedInDialog(page, verifyDialog);
    await page.keyboard.press("Escape");
    await expect(verifyDialog).toHaveCount(0);
    await expect(verifyBtn).toBeFocused();

    // 7. CreateAliasForm heading hierarchy + DiscardBackupConfirmDialog ARIA/trap/Escape/focus restore.
    await page.locator('[data-testid="fm-id-create"]').click();
    await expect(page.getByRole("heading", { level: 1, name: "New identity" })).toBeVisible();
    await page.locator('[data-testid="fm-create-alias-input"]').fill("discard-a11y");
    await page.locator('[data-testid="fm-create-submit"]').click();
    await expect(page.getByRole("heading", { level: 1, name: "Your fingerprint" })).toBeVisible();
    await page.locator('[data-testid="fm-create-backup-now"]').click();
    await page.locator('[data-testid="fm-backup-download"]').click();
    const discardBtn = page.locator('[data-testid="fm-create-discard"]');
    await discardBtn.focus();
    await discardBtn.click();
    const discardDialog = page.locator("#fm-discard-backup-dialog");
    await expectDialogSemantics(discardDialog, "Discard backed-up identity?");
    await expectFocusTrappedInDialog(page, discardDialog);
    await page.keyboard.press("Escape");
    await expect(discardDialog).toHaveCount(0);
    await expect(discardBtn).toBeFocused();
  });

  test("mailbox landmarks, heading hierarchy, toast live regions, mobile drawer, keyboard message rows, nested thread expander, ComposeSheet, and stacked SettingsShell dialogs", async ({
    page,
  }, testInfo) => {
    await page.goto("/");
    await waitForApp(page);

    await page
      .locator('[data-testid="fm-id-row"][data-alias="address1"] [data-testid="fm-id-open"]')
      .click();
    await page.locator('[data-testid="fm-app"]').waitFor({ timeout: 10_000 });

    // 1. Mailbox landmarks and heading hierarchy (h1 present even before selecting a message).
    await expect(page.locator("header.topbar")).toHaveCount(1);
    await expect(page.locator("main.main")).toHaveCount(1);
    await expect(page.locator('nav.sidebar[aria-label]')).toHaveCount(1);
    await expect(page.locator("h1.list-title")).toContainText("Inbox");

    // 2. Permanently mounted toast live-region containers when empty.
    const toastStack = page.locator(".toast-stack");
    await expect(toastStack).toHaveCount(1);
    const politeRegion = toastStack.locator(
      ':scope > .toast-live-region[role="status"][aria-live="polite"]',
    );
    const assertiveRegion = toastStack.locator(
      ':scope > .toast-live-region[role="alert"][aria-live="assertive"]',
    );
    await expect(politeRegion).toHaveCount(1);
    await expect(assertiveRegion).toHaveCount(1);
    await expect(toastStack.locator('[data-testid="fm-toast"]')).toHaveCount(0);

    // Sidebar Inbox unread count exposes screen-reader "unread" cue without mutating `.count`.
    await openNav(page);
    const inboxNav = page.locator('[data-testid="fm-folder-inbox"]');
    await expect(inboxNav).toContainText(/unread/i);
    await expect(inboxNav.locator(".count")).toHaveText(/^\d+$/);

    // 3. Mobile off-canvas drawer: Escape closes immediately from hamburger trigger AND from inside drawer,
    // and closed drawer is visibility: hidden and excluded from Tab order.
    if (testInfo.project.name === "mobile-chrome") {
      const burger = page.locator('[data-testid="fm-hamburger"]');
      // openNav() left the drawer open and focus on #fm-hamburger-btn; Escape closes it directly.
      await expect(burger).toHaveAttribute("aria-expanded", "true");
      await expect(burger).toHaveAttribute("aria-controls", "fm-sidebar-nav");
      await page.keyboard.press("Escape");
      await expect(burger).toHaveAttribute("aria-expanded", "false");
      await expect(burger).toBeFocused();

      const sidebarVisibilityClosed = await page
        .locator("#fm-sidebar-nav")
        .evaluate((el) => getComputedStyle(el).visibility);
      expect(sidebarVisibilityClosed).toBe("hidden");

      // Tabbing through topbar must never land inside #fm-sidebar-nav while closed.
      await burger.focus();
      for (let i = 0; i < 6; i++) {
        await page.keyboard.press("Tab");
        const inSidebar = await page.evaluate(() => {
          const nav = document.getElementById("fm-sidebar-nav");
          return !!nav && nav.contains(document.activeElement);
        });
        expect(inSidebar, `Tab step ${i} entered closed mobile drawer`).toBe(false);
      }

      // Opening drawer makes it visible; Escape from inside nav closes it and restores focus to hamburger.
      await burger.click();
      await expect(burger).toHaveAttribute("aria-expanded", "true");
      await expect
        .poll(() =>
          page.locator("#fm-sidebar-nav").evaluate((el) => getComputedStyle(el).visibility),
        )
        .toBe("visible");
      const drawerComposeBtn = page.locator('[data-testid="fm-compose-btn"]');
      await drawerComposeBtn.focus();
      await expect(drawerComposeBtn).toBeFocused();
      await page.keyboard.press("Escape");
      await expect(burger).toHaveAttribute("aria-expanded", "false");
      await expect(burger).toBeFocused();
    }

    // 4. Keyboard-operable message rows (<article>) and screen-reader unread state.
    const unreadRow = page.locator('article[data-testid="fm-thread-group"].unread').first();
    await expect(unreadRow).toBeVisible();
    await expect(unreadRow).toHaveAttribute("tabindex", "0");
    await expect(unreadRow).toHaveAttribute("role", "button");
    await expect(unreadRow).toContainText(/unread/i);

    // Activate Lunch tomorrow? thread via keyboard Enter.
    const lunchRow = page
      .locator('article[data-testid="fm-thread-group"]')
      .filter({ hasText: "Lunch tomorrow?" })
      .first();
    await lunchRow.focus();
    await expect(lunchRow).toBeFocused();
    await page.keyboard.press("Enter");

    // Thread detail exposes <h2> subject (below h1.list-title) and nested thread expander <button>.
    await expect(page.locator("h2.ft-subj")).toContainText("Lunch tomorrow?");
    const nestedExpands = page.locator('button[data-testid="fm-thread-expand"]');
    const oldestNestedExpand = nestedExpands.first();
    const newestNestedExpand = nestedExpands.last();
    await expect(oldestNestedExpand).toBeVisible();
    await expect(oldestNestedExpand).toHaveAttribute("type", "button");
    await expect(oldestNestedExpand).toHaveAttribute("aria-expanded", "false");
    await expect(oldestNestedExpand).toHaveAttribute("aria-label", /^Expand message from /);
    await expect(newestNestedExpand).toHaveAttribute("aria-expanded", "true");
    await expect(newestNestedExpand).toHaveAttribute("aria-label", /^Collapse message from /);
    await oldestNestedExpand.focus();
    await page.keyboard.press("Enter");
    await expect(oldestNestedExpand).toHaveAttribute("aria-expanded", "true");
    await expect(oldestNestedExpand).toHaveAttribute("aria-label", /^Collapse message from /);
    await page.keyboard.press("Space");
    await expect(oldestNestedExpand).toHaveAttribute("aria-expanded", "false");
    await expect(oldestNestedExpand).toHaveAttribute("aria-label", /^Expand message from /);

    // Archive the open message and verify Space-key activation of fm-archive-card.
    await page.locator('[data-testid="fm-archive"]').first().click();
    const backBtn = page.locator('[data-testid="fm-back-btn"]');
    if (await backBtn.isVisible().catch(() => false)) {
      await backBtn.click();
    }
    await openNav(page);
    await page.locator('[data-testid="fm-folder-archive"]').click();
    const archiveCard = page.locator('article[data-testid="fm-archive-card"]').first();
    await expect(archiveCard).toBeVisible();
    await expect(archiveCard).toHaveAttribute("tabindex", "0");
    await expect(archiveCard).toHaveAttribute("role", "button");
    await archiveCard.focus();
    await expect(archiveCard).toBeFocused();
    await page.keyboard.press("Space");
    await expect(page.locator("h2.detail-subj")).toContainText("Lunch tomorrow?");

    // 5. ComposeSheet: dialog ARIA, wrap-boundary Tab trap, assertive 8s Error toast live region
    // + dismiss click under pointer-events: none stack, autocomplete-first Escape, idempotent
    // double-Escape, and focus restoration (including mobile fallback to #fm-hamburger-btn).
    if (await backBtn.isVisible().catch(() => false)) {
      await backBtn.click();
    }
    await openNav(page);
    const composeBtn = page.locator('[data-testid="fm-compose-btn"]');
    await composeBtn.focus();
    await composeBtn.click();
    const composeSheet = page.locator('[data-testid="fm-compose-sheet"]');
    await expectDialogSemantics(composeSheet, "New message");
    await expectFocusTrappedInDialog(page, composeSheet);

    // Trigger an 8s Error toast (no 2.2s TTL CI race) and verify assertive live region + dismiss click.
    const toInput = composeSheet.getByRole("combobox", { name: "To" });
    await toInput.fill("no-such-recipient");
    await composeSheet.locator('input[placeholder="subject"]').fill("Live region test");
    await composeSheet.locator("textarea.sheet-textarea").fill("Testing assertive toast.");
    await composeSheet.locator('[data-testid="fm-send"]').click();
    const assertiveToast = assertiveRegion.locator('[data-testid="fm-toast"]').first();
    await expect(assertiveToast).toBeVisible({ timeout: 5_000 });
    await expect(assertiveToast).not.toHaveAttribute("role", /.+/);
    await assertiveToast.locator(".toast-dismiss").click();
    await expect(assertiveRegion.locator('[data-testid="fm-toast"]')).toHaveCount(0);

    // Open To-autocomplete dropdown and verify first Escape closes ONLY the dropdown.
    await toInput.click();
    await toInput.fill("ali");
    await expect(toInput).toHaveAttribute("aria-expanded", "true");
    await page.keyboard.press("Escape");
    await expect(toInput).toHaveAttribute("aria-expanded", "false");
    await expect(composeSheet).toBeVisible();

    // Second Escape closes ComposeSheet; an immediate extra Escape does not toggle it back open.
    await page.keyboard.press("Escape");
    await expect(composeSheet).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(composeSheet).toHaveCount(0);
    if (testInfo.project.name === "chromium") {
      await expect(composeBtn).toBeFocused();
    } else {
      await expect(page.locator('[data-testid="fm-hamburger"]')).toBeFocused();
    }

    // Closing ComposeSheet with unsent text auto-saved a draft; verify Enter activates fm-draft-card.
    await openNav(page);
    await page.locator('[data-testid="fm-folder-drafts"]').click();
    const draftCard = page.locator('article[data-testid="fm-draft-card"]').first();
    await expect(draftCard).toBeVisible();
    await expect(draftCard).toHaveAttribute("tabindex", "0");
    await expect(draftCard).toHaveAttribute("role", "button");
    await draftCard.focus();
    await expect(draftCard).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(composeSheet).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(composeSheet).toHaveCount(0);

    // Send a real message to address2 so Sent has a row and verify Space activation on fm-sent-card.
    await openNav(page);
    await composeBtn.click();
    await expect(composeSheet).toBeVisible();
    await composeSheet.getByRole("combobox", { name: "To" }).fill("address2");
    await composeSheet.locator('input[placeholder="subject"]').fill("Sent keyboard test");
    await composeSheet.locator("textarea.sheet-textarea").fill("Body for sent card test.");
    await composeSheet.locator('[data-testid="fm-send"]').click();
    await expect(composeSheet).toHaveCount(0);
    await openNav(page);
    await page.locator('[data-testid="fm-folder-sent"]').click();
    const sentCard = page.locator('article[data-testid="fm-sent-card"]').first();
    await expect(sentCard).toBeVisible();
    await expect(sentCard).toHaveAttribute("tabindex", "0");
    await expect(sentCard).toHaveAttribute("role", "button");
    await sentCard.focus();
    await page.keyboard.press("Space");
    await expect(page.locator("h2.detail-subj")).toContainText("Sent keyboard test");
    if (await backBtn.isVisible().catch(() => false)) {
      await backBtn.click();
    }

    // 6. SettingsShell dialog + background main inert + hamburger disabled on mobile +
    // identity switcher Escape (both from trigger and from listbox) + stacked ImportContactForm Escape.
    const settingsBtn = page.locator('[data-testid="fm-settings-btn"]');
    await settingsBtn.focus();
    await settingsBtn.click();
    const settingsDialog = page.locator('[data-testid="fm-settings-shell"]');
    await expectDialogSemantics(settingsDialog, "Settings");
    // Background <main class="main"> is marked inert and there is no nested <main> inside SettingsShell.
    await expect
      .poll(() => page.locator("main.main").evaluate((el) => (el as HTMLElement).inert))
      .toBe(true);
    await expect(settingsDialog.locator("main")).toHaveCount(0);
    await expect(settingsDialog.locator('nav.fm-set-nav[aria-label]')).toHaveCount(1);
    await expect(settingsDialog.locator('[role="status"]').first()).toBeVisible();
    if (testInfo.project.name === "mobile-chrome") {
      await expect(page.locator('[data-testid="fm-hamburger"]')).toBeDisabled();
    }
    await expectFocusTrappedInDialog(page, settingsDialog);

    // Identity switcher Escape from trigger button itself keeps SettingsShell open.
    const identSwitcherBtn = settingsDialog.locator('[data-testid="fm-settings-ident-switcher"]');
    await identSwitcherBtn.click();
    const identListbox = settingsDialog.locator('[role="listbox"][aria-label="Switch identity"]');
    await expect(identListbox).toBeVisible();
    await expect(identSwitcherBtn).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(identListbox).toHaveCount(0);
    await expect(settingsDialog).toBeVisible();
    await expect(identSwitcherBtn).toBeFocused();

    // Identity switcher Escape from inside listbox option also closes only the listbox + restores focus.
    await identSwitcherBtn.click();
    await expect(identListbox).toBeVisible();
    const firstIdentOption = identListbox.locator('[role="option"]').first();
    await firstIdentOption.focus();
    await expect(firstIdentOption).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(identListbox).toHaveCount(0);
    await expect(settingsDialog).toBeVisible();
    await expect(identSwitcherBtn).toBeFocused();

    // Open Contacts tab and open ImportContactForm stacked ON TOP of SettingsShell.
    await settingsDialog
      .locator('[data-testid="fm-settings-nav-item"][data-screen="contacts"]')
      .click();
    const contactsImportBtn = page.locator('[data-testid="fm-contacts-import-btn"]');
    await contactsImportBtn.focus();
    await contactsImportBtn.click();
    const stackedImport = page.locator('[data-testid="fm-import-contact-modal"]');
    await expectDialogSemantics(stackedImport, "Import contact");
    await expectFocusTrappedInDialog(page, stackedImport);

    // First Escape closes ONLY the stacked ImportContactForm and restores focus to its opener inside Settings.
    await page.keyboard.press("Escape");
    await expect(stackedImport).toHaveCount(0);
    await expect(settingsDialog).toBeVisible();
    await expect(contactsImportBtn).toBeFocused();

    // Second Escape closes SettingsShell, clears inert on <main class="main">, and restores focus to Settings button.
    await page.keyboard.press("Escape");
    await expect(settingsDialog).toHaveCount(0);
    await expect
      .poll(() => page.locator("main.main").evaluate((el) => (el as HTMLElement).inert))
      .toBe(false);
    await expect(settingsBtn).toBeFocused();

    // On mobile, opening SettingsShell from Sidebar Contacts closes the drawer and disables
    // #fm-hamburger-btn while Settings is open; Escape must still restore focus to #fm-hamburger-btn
    // once Topbar re-enables it.
    if (testInfo.project.name === "mobile-chrome") {
      await openNav(page);
      const sidebarContacts = page.locator('[data-testid="fm-sidebar-contacts"]');
      await sidebarContacts.focus();
      await sidebarContacts.click();
      await expect(settingsDialog).toBeVisible();
      await expect(page.locator('[data-testid="fm-hamburger"]')).toBeDisabled();
      await page.keyboard.press("Escape");
      await expect(settingsDialog).toHaveCount(0);
      await expect(page.locator('[data-testid="fm-hamburger"]')).toBeEnabled();
      await expect(page.locator('[data-testid="fm-hamburger"]')).toBeFocused();
    }
  });

  test("ConfirmIdentityPrompt stacked over ComposeSheet has dialog ARIA, wrap trap, and topmost-only Escape", async ({
    page,
  }) => {
    await page.goto("/?migration-fixture=data");
    await waitForApp(page);
    await page.locator('[data-testid="fm-migration-report"]').waitFor({ state: "attached", timeout: 30_000 });

    await page
      .locator('[data-testid="fm-id-row"][data-alias="alice"] [data-testid="fm-id-open"]')
      .click();
    await page.locator('[data-testid="fm-app"]').waitFor({ timeout: 10_000 });

    await openNav(page);
    await page.locator('[data-testid="fm-compose-btn"]').click();
    const composeSheet = page.locator('[data-testid="fm-compose-sheet"]');
    await expect(composeSheet).toBeVisible();
    await composeSheet.getByRole("combobox", { name: "To" }).fill("address2");
    await composeSheet.locator('input[placeholder="subject"]').fill("Confirm prompt a11y");
    await composeSheet.locator("textarea.sheet-textarea").fill("Testing stacked prompt.");

    const sendBtn = composeSheet.locator('[data-testid="fm-send"]');
    await sendBtn.focus();
    await sendBtn.click();

    const confirmDialog = page.locator('[data-testid="fm-confirm-identity"]');
    await expectDialogSemantics(confirmDialog, "Confirm this identity is yours");
    await expectFocusTrappedInDialog(page, confirmDialog);

    // Escape closes ONLY ConfirmIdentityPrompt while leaving ComposeSheet open and restoring focus to Send.
    await page.keyboard.press("Escape");
    await expect(confirmDialog).toHaveCount(0);
    await expect(composeSheet).toBeVisible();
    await expect(sendBtn).toBeFocused();
  });
});
