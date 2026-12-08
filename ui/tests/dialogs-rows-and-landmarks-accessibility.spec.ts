import { test, expect, Page, Locator } from "@playwright/test";
import { APP_NAME } from "./app-name";

// Guards freenet/mail#391:
// - Keyboard-focusable and Enter/Space-activatable message rows (<article>) + screen-reader unread cues
// - Keyboard-operable <button> nested thread expander with aria-expanded (replacing clickable <span>)
// - Dialog ARIA (role="dialog", aria-modal="true", aria-labelledby), Tab/Shift+Tab focus trap,
//   Escape dismissal (including stacked dialogs & autocomplete-first Escape), and focus restoration
// - Off-screen mobile drawer excluded from Tab order when closed (visibility: hidden on <=768px)
// - Landmarks (<header>, <main>, named <nav>), heading hierarchy, inline role="alert"/"status",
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

async function expectFocusTrappedInDialog(page: Page, dialog: Locator, steps = 12) {
  // Move focus inside dialog (or verify it is already inside) and press Tab `steps` times
  // plus Shift+Tab back across the boundary to prove focus never escapes.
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

  const visited = new Set<string>();
  for (let i = 0; i < steps; i++) {
    await page.keyboard.press("Tab");
    const info = await dialog.evaluate((dlg) => {
      const active = document.activeElement as HTMLElement | null;
      return {
        inside: !!active && dlg.contains(active),
        tag: active?.tagName || "",
        key: `${active?.tagName}:${active?.getAttribute("data-testid") || active?.id || active?.textContent?.trim().slice(0, 24) || ""}`,
      };
    });
    expect(info.inside, `Tab step ${i} escaped dialog (landed on ${info.key})`).toBe(true);
    visited.add(info.key);
  }
  expect(visited.size, "Tab should cycle through focusable controls inside dialog").toBeGreaterThanOrEqual(2);

  // Reverse Shift+Tab should also stay trapped inside the dialog.
  for (let i = 0; i < 4; i++) {
    await page.keyboard.press("Shift+Tab");
    const inside = await dialog.evaluate((dlg) => {
      const active = document.activeElement;
      return !!active && dlg.contains(active);
    });
    expect(inside, `Shift+Tab step ${i} escaped dialog`).toBe(true);
  }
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

    // 2. Delete Identity modal: dialog ARIA, inline alert error, Tab trap, Escape + focus restore.
    const deleteBtn = row.locator('[data-testid="fm-id-delete"]');
    await deleteBtn.focus();
    await deleteBtn.click();
    const deleteDialog = page.locator('[role="dialog"]', { hasText: "Delete identity?" });
    await expectDialogSemantics(deleteDialog, "Delete identity?");
    await expectFocusTrappedInDialog(page, deleteDialog, 8);
    await deleteDialog.locator('[data-testid="fm-delete-confirm-input"]').fill("wrong-name");
    await deleteDialog.locator('[data-testid="fm-delete-confirm-submit"]').click();
    await expect(deleteDialog.locator('[role="alert"]')).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(deleteDialog).toHaveCount(0);
    await expect(deleteBtn).toBeFocused();

    // 3. BackupKeyModal: dialog ARIA, Tab trap, Escape + focus restore.
    const backupBtn = row.locator('[data-testid="fm-id-backup"]');
    await backupBtn.focus();
    await backupBtn.click();
    const backupDialog = page.locator('[data-testid="fm-backup-modal"]');
    await expectDialogSemantics(backupDialog, /Back up address1/);
    await expectFocusTrappedInDialog(page, backupDialog, 8);
    await page.keyboard.press("Escape");
    await expect(backupDialog).toHaveCount(0);
    await expect(backupBtn).toBeFocused();

    // 4. ShareContactModal: dialog ARIA, Tab trap, Escape + focus restore.
    const shareBtn = row.locator('[data-testid="fm-id-share"]');
    await shareBtn.focus();
    await shareBtn.click();
    const shareDialog = page.locator('[data-testid="fm-share-modal"]');
    await expectDialogSemantics(shareDialog, /Share address1/);
    await expectFocusTrappedInDialog(page, shareDialog, 8);
    await page.keyboard.press("Escape");
    await expect(shareDialog).toHaveCount(0);
    await expect(shareBtn).toBeFocused();

    // 5. ImportContactForm: dialog ARIA, Tab trap, Escape + focus restore.
    const importBtn = page.locator('[data-testid="fm-contact-import"]');
    await importBtn.focus();
    await importBtn.click();
    const importDialog = page.locator('[data-testid="fm-import-contact-modal"]');
    await expectDialogSemantics(importDialog, "Import contact");
    await expectFocusTrappedInDialog(page, importDialog, 8);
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

    // 6. VerifyContactModal: dialog ARIA, Tab trap, Escape + focus restore.
    const verifyRow = page.locator(
      '[data-testid="contact-row"][data-alias="dialog-a11y-contact"]',
    );
    await expect(verifyRow).toBeVisible({ timeout: 5_000 });
    const verifyBtn = verifyRow.locator('[data-testid="fm-contact-verify"]');
    await verifyBtn.focus();
    await verifyBtn.click();
    const verifyDialog = page.locator('[data-testid="fm-verify-contact-modal"]');
    await expectDialogSemantics(verifyDialog, "Mark contact verified");
    await expectFocusTrappedInDialog(page, verifyDialog, 8);
    await page.keyboard.press("Escape");
    await expect(verifyDialog).toHaveCount(0);
    await expect(verifyBtn).toBeFocused();
  });

  test("mailbox landmarks, permanently mounted toast live regions, mobile drawer Tab exclusion, keyboard message rows, nested thread expander, ComposeSheet, and stacked SettingsShell dialogs", async ({
    page,
  }, testInfo) => {
    await page.goto("/");
    await waitForApp(page);

    await page
      .locator('[data-testid="fm-id-row"][data-alias="address1"] [data-testid="fm-id-open"]')
      .click();
    await page.locator('[data-testid="fm-app"]').waitFor({ timeout: 10_000 });

    // 1. Mailbox landmarks and heading hierarchy.
    await expect(page.locator("header.topbar")).toHaveCount(1);
    await expect(page.locator("main.main")).toHaveCount(1);
    await expect(page.locator('nav.sidebar[aria-label]')).toHaveCount(1);
    await expect(page.locator("h2.list-title")).toContainText("Inbox");

    // 2. Permanently mounted toast live-region containers when empty.
    const toastStack = page.locator(".toast-stack");
    await expect(toastStack).toHaveCount(1);
    await expect(
      toastStack.locator(':scope > .toast-live-region[role="status"][aria-live="polite"]'),
    ).toHaveCount(1);
    await expect(
      toastStack.locator(':scope > .toast-live-region[role="alert"][aria-live="assertive"]'),
    ).toHaveCount(1);
    await expect(toastStack.locator('[data-testid="fm-toast"]')).toHaveCount(0);

    // 3. Mobile off-canvas drawer excluded from Tab order when closed, and Escape closes it.
    if (testInfo.project.name === "mobile-chrome") {
      const burger = page.locator('[data-testid="fm-hamburger"]');
      await expect(burger).toHaveAttribute("aria-expanded", "false");
      await expect(burger).toHaveAttribute("aria-controls", "fm-sidebar-nav");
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

      // Opening drawer makes it visible; Escape closes it and restores focus to hamburger.
      await burger.click();
      await expect(burger).toHaveAttribute("aria-expanded", "true");
      await expect
        .poll(() =>
          page.locator("#fm-sidebar-nav").evaluate((el) => getComputedStyle(el).visibility),
        )
        .toBe("visible");
      await page.locator('[data-testid="fm-compose-btn"]').focus();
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

    // Thread detail exposes <h1> subject and nested thread expander is a real <button> with aria-expanded.
    await expect(page.locator("h1.ft-subj")).toContainText("Lunch tomorrow?");
    const nestedExpands = page.locator('button[data-testid="fm-thread-expand"]');
    const oldestNestedExpand = nestedExpands.first();
    const newestNestedExpand = nestedExpands.last();
    await expect(oldestNestedExpand).toBeVisible();
    await expect(oldestNestedExpand).toHaveAttribute("type", "button");
    await expect(oldestNestedExpand).toHaveAttribute("aria-expanded", "false");
    await expect(newestNestedExpand).toHaveAttribute("aria-expanded", "true");
    await oldestNestedExpand.focus();
    await page.keyboard.press("Enter");
    await expect(oldestNestedExpand).toHaveAttribute("aria-expanded", "true");
    await page.keyboard.press("Space");
    await expect(oldestNestedExpand).toHaveAttribute("aria-expanded", "false");

    // Archive the currently open message to exercise both the polite toast live region
    // and Space-key activation of an archived message card (<article>).
    await page.locator('[data-testid="fm-archive"]').first().click();
    const politeRegion = toastStack.locator(
      ':scope > .toast-live-region[role="status"][aria-live="polite"]',
    );
    const liveToast = politeRegion.locator('[data-testid="fm-toast"]').first();
    await expect(liveToast).toBeVisible({ timeout: 5_000 });
    await expect(liveToast).not.toHaveAttribute("role", /.+/);

    // On mobile, return to list before switching to Archive and Space-activating the archived card.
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
    await page.keyboard.press("Space");
    await expect(page.locator("h1.detail-subj")).toBeVisible();

    // 5. ComposeSheet: dialog ARIA, Tab trap, Escape closes autocomplete first then sheet + restores focus.
    if (await backBtn.isVisible().catch(() => false)) {
      await backBtn.click();
    }
    await openNav(page);
    const composeBtn = page.locator('[data-testid="fm-compose-btn"]');
    await composeBtn.focus();
    await composeBtn.click();
    const composeSheet = page.locator('[data-testid="fm-compose-sheet"]');
    await expectDialogSemantics(composeSheet, "New message");
    await expectFocusTrappedInDialog(page, composeSheet, 10);

    // Open To-autocomplete dropdown and verify first Escape closes ONLY the dropdown.
    const toInput = composeSheet.getByRole("combobox", { name: "To" });
    await toInput.click();
    await toInput.fill("ali");
    await expect(toInput).toHaveAttribute("aria-expanded", "true");
    await page.keyboard.press("Escape");
    await expect(toInput).toHaveAttribute("aria-expanded", "false");
    await expect(composeSheet).toBeVisible();

    // Second Escape closes ComposeSheet.
    await page.keyboard.press("Escape");
    await expect(composeSheet).toHaveCount(0);
    if (testInfo.project.name === "chromium") {
      await expect(composeBtn).toBeFocused();
    }

    // 6. SettingsShell dialog + background main inert + stacked ImportContactForm Escape order.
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
    await expectFocusTrappedInDialog(page, settingsDialog, 10);

    // Open the identity-switcher popover inside SettingsShell and confirm Escape closes
    // only the popover and restores focus to the switcher button (keeping SettingsShell open).
    const identSwitcherBtn = settingsDialog.locator('[data-testid="fm-settings-ident-switcher"]');
    await identSwitcherBtn.click();
    const identListbox = settingsDialog.locator('[role="listbox"][aria-label="Switch identity"]');
    await expect(identListbox).toBeVisible();
    await identListbox.locator('[role="option"]').first().focus();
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
    await expectFocusTrappedInDialog(page, stackedImport, 8);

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
  });
});
