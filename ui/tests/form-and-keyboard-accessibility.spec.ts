import { test, expect, Page } from "@playwright/test";
import { APP_NAME } from "./app-name";

// Guards freenet/mail#390:
// - <html lang="en">
// - Keyboard-operable verification checkboxes (Tab/focus + Space) in
//   ImportContactForm and VerifyContactModal
// - Programmatic accessible names on form inputs, textareas, and selects
// - ARIA state/combobox attributes (aria-expanded, aria-current="page",
//   aria-pressed, aria-controls, aria-activedescendant)
// - Visible :focus-visible outline styles on keyboard-focused controls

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

async function expectAllVisibleFormControlsNamed(page: Page, surface: string) {
  const controls = page.locator("input:visible, textarea:visible, select:visible");
  const handles = await controls.all();
  for (let i = 0; i < handles.length; i++) {
    const el = handles[i];
    const meta = await el
      .evaluate((node) => {
        const tag = node.tagName.toLowerCase();
        const tid = node.getAttribute("data-testid") || "";
        const ph = node.getAttribute("placeholder") || "";
        return `${tag} testid="${tid}" placeholder="${ph}"`;
      })
      .catch(() => `index=${i}`);
    await expect(
      el,
      `${surface}: form control #${i} (${meta}) must have a programmatic accessible name`,
    ).toHaveAccessibleName(/[A-Za-z0-9]/);
  }
}

test.describe("Form labels, keyboard checkboxes, ARIA state, and focus rings (freenet/mail#390)", () => {
  test("document has lang=en, pre-login form controls are labeled, and verification checkboxes toggle via keyboard Space", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    // 1. Document language attribute.
    await expect(page.locator("html")).toHaveAttribute("lang", "en");

    // 2. Inline rename and delete confirmation inputs have programmatic names.
    const row = page.locator('[data-testid="fm-id-row"][data-alias="address1"]');
    await expect(row).toBeVisible();
    await row.locator('[data-testid="fm-id-rename"]').click();
    await expect(page.locator('[data-testid="fm-rename-input"]')).toHaveAccessibleName(
      "New alias for address1",
    );
    await expectAllVisibleFormControlsNamed(page, "inline rename");
    await row.getByRole("button", { name: "Cancel" }).click();

    await row.locator('[data-testid="fm-id-delete"]').click();
    await expect(page.locator('[data-testid="fm-delete-confirm-input"]')).toHaveAccessibleName(
      "Type address1 to confirm deletion",
    );
    await expectAllVisibleFormControlsNamed(page, "delete identity confirmation");
    await page.locator('[data-testid="fm-delete-confirm-cancel"]').click();

    // 3. Create identity form inputs have <label for> associations.
    await page.locator('[data-testid="fm-id-create"]').click();
    await expect(page.getByRole("textbox", { name: "Alias" })).toBeVisible();
    await expect(page.getByRole("textbox", { name: "Description (optional)" })).toBeVisible();
    await expectAllVisibleFormControlsNamed(page, "create identity form");
    await page.getByRole("button", { name: "Cancel" }).click();

    // 4. Restore identity form inputs have <label for> associations.
    await page.locator('[data-testid="fm-id-restore"]').click();
    await expect(page.getByRole("textbox", { name: "Recovery key" })).toBeVisible();
    await expect(page.getByRole("textbox", { name: "Alias" })).toBeVisible();
    await expect(page.getByRole("textbox", { name: "Description (optional)" })).toBeVisible();
    await expectAllVisibleFormControlsNamed(page, "restore identity form");
    await page.getByRole("button", { name: "Cancel" }).click();

    // 5. ImportContactForm: labels + keyboard-operable checkbox (Space toggles checked state).
    await page.locator('[data-testid="fm-contact-import"]').click();
    const importModal = page.locator('[data-testid="fm-import-contact-modal"]');
    await expect(importModal).toBeVisible();
    await expect(importModal.getByRole("textbox", { name: "Inbox address" })).toBeVisible();
    await expect(
      importModal.getByRole("textbox", { name: "Your local label (must be unique)" }),
    ).toBeVisible();
    await expect(
      importModal.getByRole("textbox", { name: "Description (optional)" }),
    ).toBeVisible();
    await expectAllVisibleFormControlsNamed(page, "import contact modal");

    await importModal
      .getByRole("textbox", { name: "Inbox address" })
      .fill("5kKKaNuU8RXkbZH1J1pzkRRJiGqYJqFFR5rsTBHpAk2y");
    await importModal
      .getByRole("textbox", { name: "Your local label (must be unique)" })
      .fill("kb-verify-contact");

    // Once the fingerprint resolves, the verification checkbox must be a real
    // keyboard-focusable checkbox that toggles on Space (and stays in tab order).
    const importVerifyLabel = importModal.locator('[data-testid="fm-verify-check"]');
    await expect(importVerifyLabel).toBeVisible({ timeout: 5_000 });
    const importCheckbox = importVerifyLabel.getByRole("checkbox");
    await expect(importCheckbox).not.toBeChecked();
    await expect(importVerifyLabel).not.toHaveClass(/\bchecked\b/);

    // Focus the description field right before the checkbox and Tab into the checkbox.
    await importModal.getByRole("textbox", { name: "Description (optional)" }).focus();
    await page.keyboard.press("Tab");
    await expect(importCheckbox).toBeFocused();
    await page.keyboard.press("Space");
    await expect(importCheckbox).toBeChecked();
    await expect(importVerifyLabel).toHaveClass(/\bchecked\b/);
    // Toggle back off so we can also exercise VerifyContactModal on this contact.
    await page.keyboard.press("Space");
    await expect(importCheckbox).not.toBeChecked();
    await expect(importVerifyLabel).not.toHaveClass(/\bchecked\b/);

    await importModal.locator('[data-testid="fm-import-submit"]').click();
    await expect(importModal).toHaveCount(0);

    // 6. VerifyContactModal: keyboard-operable checkbox toggles on Space and enables submit.
    const importedRow = page.locator(
      '[data-testid="contact-row"][data-alias="kb-verify-contact"]',
    );
    await expect(importedRow).toBeVisible({ timeout: 5_000 });
    await importedRow.locator('[data-testid="fm-contact-verify"]').click();
    const verifyModal = page.locator('[data-testid="fm-verify-contact-modal"]');
    await expect(verifyModal).toBeVisible({ timeout: 5_000 });

    const verifyLabel = verifyModal.locator('[data-testid="fm-verify-check"]');
    const verifyCheckbox = verifyLabel.getByRole("checkbox");
    const verifySubmit = verifyModal.locator('[data-testid="fm-verify-contact-submit"]');
    await expect(verifyCheckbox).not.toBeChecked();
    await expect(verifySubmit).toBeDisabled();

    // Reach via keyboard focus and toggle with Space.
    await verifyCheckbox.focus();
    await expect(verifyCheckbox).toBeFocused();
    await page.keyboard.press("Space");
    await expect(verifyCheckbox).toBeChecked();
    await expect(verifyLabel).toHaveClass(/\bchecked\b/);
    await expect(verifySubmit).toBeEnabled();

    await verifySubmit.click();
    await expect(verifyModal).toHaveCount(0);
    await expect(importedRow).toContainText("verified");
  });

  test("mailbox labels, ARIA state attributes, Compose combobox, thread toggles, and focus-visible rings", async ({
    page,
  }, testInfo) => {
    await page.goto("/");
    await waitForApp(page);

    await page
      .locator('[data-testid="fm-id-row"][data-alias="address1"] [data-testid="fm-id-open"]')
      .click();
    await page.locator('[data-testid="fm-app"]').waitFor({ timeout: 10_000 });

    // 1. Search input has programmatic accessible name and visible :focus-visible outline.
    const searchInput = page.getByRole("textbox", { name: "Search messages" });
    await expect(searchInput).toBeVisible();
    await expectAllVisibleFormControlsNamed(page, "mailbox inbox");

    // 2. Mobile hamburger exposes aria-expanded matching drawer state.
    if (testInfo.project.name === "mobile-chrome") {
      const burger = page.locator('[data-testid="fm-hamburger"]');
      await expect(burger).toHaveAttribute("aria-expanded", "false");
      await burger.click();
      await expect(burger).toHaveAttribute("aria-expanded", "true");
      await burger.click();
      await expect(burger).toHaveAttribute("aria-expanded", "false");
    }

    // 3. Active folder button exposes aria-current="page" and updates on switch.
    await openNav(page);
    const inboxFolder = page.locator('[data-testid="fm-folder-inbox"]');
    const sentFolder = page.locator('[data-testid="fm-folder-sent"]');
    await expect(inboxFolder).toHaveAttribute("aria-current", "page");
    await expect(sentFolder).not.toHaveAttribute("aria-current", "page");
    await sentFolder.click();
    await openNav(page);
    await expect(sentFolder).toHaveAttribute("aria-current", "page");
    await expect(inboxFolder).not.toHaveAttribute("aria-current", "page");
    await inboxFolder.click();

    // 4. Thread quote toggle in Nested view exposes aria-expanded.
    const threadRow = page.locator('[data-testid="fm-thread-group"]').filter({ hasText: "Lunch tomorrow?" }).first();
    await expect(threadRow).toBeVisible();
    await threadRow.click();
    const quoteToggle = page.locator("button.ft-quote-toggle").first();
    await expect(quoteToggle).toBeVisible();
    await expect(quoteToggle).toHaveAttribute("aria-expanded", "false");
    await quoteToggle.click();
    await expect(quoteToggle).toHaveAttribute("aria-expanded", "true");

    // 5. Compose sheet: labeled fields + combobox ARIA (aria-controls, aria-activedescendant, keyboard nav).
    await openNav(page);
    await page.locator('[data-testid="fm-compose-btn"]').click();
    const sheet = page.locator('[data-testid="fm-compose-sheet"]');
    await expect(sheet).toBeVisible();
    const toInput = sheet.getByRole("combobox", { name: "To" });
    await expect(toInput).toBeVisible();
    await expect(sheet.getByRole("textbox", { name: "Subject" })).toBeVisible();
    await expect(sheet.getByRole("textbox", { name: "Message body" })).toBeVisible();
    await expectAllVisibleFormControlsNamed(page, "compose sheet");

    await toInput.click();
    await toInput.fill("ali");
    await expect(toInput).toHaveAttribute("aria-expanded", "true");
    await expect(toInput).toHaveAttribute("aria-controls", "fm-compose-autocomplete-list");
    await expect(page.locator("#fm-compose-autocomplete-list")).toBeVisible();
    await toInput.press("ArrowDown");
    const activeDesc = await toInput.getAttribute("aria-activedescendant");
    expect(activeDesc).toBeTruthy();
    await expect(page.locator(`#${activeDesc}`)).toBeVisible();
    await toInput.press("Enter");
    await expect(toInput).toHaveAttribute("aria-expanded", "false");
    await sheet.locator(".sheet-x").click();
    await expect(sheet).toHaveCount(0);

    // 6. Settings: aria-current="page" on nav items, aria-pressed on AFT tiers,
    //    programmatic labels on every form control across all tabs, and visible
    //    :focus-visible outline when navigating with keyboard Tab.
    await page.locator('[data-testid="fm-settings-btn"]').click();
    await expect(page.locator(".fm-set-nav")).toBeVisible();

    const accountNav = page.locator('[data-testid="fm-settings-nav-item"][data-screen="account"]');
    const aftNav = page.locator('[data-testid="fm-settings-nav-item"][data-screen="aft"]');
    await expect(accountNav).toHaveAttribute("aria-current", "page");
    await expect(aftNav).not.toHaveAttribute("aria-current", "page");

    // Keyboard Tab onto a settings nav button must render a visible focus outline
    // (verifies removal of `outline: none` / `all: unset` regressions).
    await accountNav.focus();
    await page.keyboard.press("Tab");
    const focusOutline = await page.evaluate(() => {
      const el = document.activeElement as HTMLElement | null;
      if (!el) return null;
      const cs = getComputedStyle(el);
      return {
        tag: el.tagName,
        matchesFocusVisible: el.matches(":focus-visible"),
        outlineStyle: cs.outlineStyle,
        outlineWidth: parseFloat(cs.outlineWidth) || 0,
      };
    });
    expect(focusOutline).not.toBeNull();
    expect(focusOutline!.matchesFocusVisible).toBe(true);
    expect(focusOutline!.outlineStyle).not.toBe("none");
    expect(focusOutline!.outlineWidth).toBeGreaterThan(0);

    // Visit every settings tab and assert every visible input/textarea/select is named.
    const slugs = [
      "account",
      "privacy",
      "aft",
      "inbox",
      "contacts",
      "address",
      "appearance",
      "advanced",
    ];
    for (const slug of slugs) {
      const navItem = page.locator(
        `[data-testid="fm-settings-nav-item"][data-screen="${slug}"]`,
      );
      await navItem.click();
      await expect(navItem).toHaveAttribute("aria-current", "page");
      await expectAllVisibleFormControlsNamed(page, `settings:${slug}`);

      if (slug === "aft") {
        const tiers = page.locator('[data-testid="fm-aft-tier"]');
        await expect(tiers.first()).toBeVisible();
        const pressedCount = await page
          .locator('[data-testid="fm-aft-tier"][aria-pressed="true"]')
          .count();
        expect(pressedCount).toBe(1);
        const unpressedCount = await page
          .locator('[data-testid="fm-aft-tier"][aria-pressed="false"]')
          .count();
        expect(unpressedCount).toBeGreaterThan(0);
      }

      if (slug === "inbox") {
        // Switch to compact thread view so we can also verify compact thread aria-expanded.
        const viewSelect = page.getByRole("combobox", { name: "Thread view" });
        await expect(viewSelect).toBeVisible();
        await viewSelect.selectOption("compact");
      }
    }

    // 7. Return to mailbox and verify compact thread row expanders expose aria-expanded.
    await page.locator('[data-testid="fm-settings-back"]').click();
    await expect(page.locator('[data-testid="fm-app"]')).toBeVisible();
    const compactThreadRow = page
      .locator('[data-testid="fm-thread-group"]')
      .filter({ hasText: "Lunch tomorrow?" })
      .first();
    await compactThreadRow.click();
    const expandBtns = page.locator('button[data-testid="fm-thread-expand"]');
    await expect(expandBtns.first()).toBeVisible();
    const firstBtn = expandBtns.first();
    const initialExpanded = await firstBtn.getAttribute("aria-expanded");
    expect(initialExpanded === "true" || initialExpanded === "false").toBe(true);
    await firstBtn.click();
    await expect(firstBtn).toHaveAttribute(
      "aria-expanded",
      initialExpanded === "true" ? "false" : "true",
    );
  });
});
