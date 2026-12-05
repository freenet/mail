import { test, expect, Page, Locator } from "@playwright/test";
import { APP_NAME } from "./app-name";

// Guards freenet/mail#390:
// - <html lang="en">
// - Keyboard-operable verification checkboxes (Tab/focus + Space + visible focus ring)
//   in ImportContactForm (both pre-login .fm-pre and logged-in .fm-app) and VerifyContactModal
// - Explicit programmatic labels (<label for>, wrapping <label>, aria-label, or aria-labelledby)
//   on form inputs, textareas, and selects (not vacuous placeholder fallback)
// - ARIA state/combobox attributes (aria-expanded, aria-current="page",
//   aria-pressed, conditional aria-controls, aria-activedescendant)
// - Visible :focus-visible outline styles on previously suppressed targets (inputs/textareas,
//   .verify-check:has(:focus-visible), and former all:unset Settings buttons)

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

async function expectVisibleFocusOutline(locator: Locator, label: string) {
  await expect
    .poll(
      () =>
        locator.evaluate((el) => {
          const cs = getComputedStyle(el);
          return {
            style: cs.outlineStyle,
            width: parseFloat(cs.outlineWidth) || 0,
          };
        }),
      { message: `${label}: expected visible focus outline` },
    )
    .toEqual(
      expect.objectContaining({
        style: expect.not.stringMatching(/^none$/),
        width: expect.any(Number),
      }),
    );
  const width = await locator.evaluate((el) => parseFloat(getComputedStyle(el).outlineWidth) || 0);
  expect(width, `${label}: outlineWidth must be > 0`).toBeGreaterThan(0);
}

async function expectAllVisibleFormControlsNamed(
  page: Page,
  surface: string,
  minCount = 1,
) {
  const controls = page.locator("input:visible, textarea:visible, select:visible");
  const handles = await controls.all();
  expect(
    handles.length,
    `${surface}: expected at least ${minCount} visible form control(s)`,
  ).toBeGreaterThanOrEqual(minCount);
  for (let i = 0; i < handles.length; i++) {
    const el = handles[i];
    const info = await el.evaluate((node) => {
      const tag = node.tagName.toLowerCase();
      const tid = node.getAttribute("data-testid") || "";
      const ph = node.getAttribute("placeholder") || "";
      const ariaLabel = (node.getAttribute("aria-label") || "").trim();
      const ariaLabelledBy = (node.getAttribute("aria-labelledby") || "").trim();
      const labels = (node as HTMLInputElement).labels;
      const hasForOrWrapLabel = !!labels && labels.length > 0;
      return {
        meta: `${tag} testid="${tid}" placeholder="${ph}"`,
        hasExplicitLabel: ariaLabel.length > 0 || ariaLabelledBy.length > 0 || hasForOrWrapLabel,
      };
    });
    expect(
      info.hasExplicitLabel,
      `${surface}: control #${i} (${info.meta}) must have an explicit programmatic label (not placeholder-only)`,
    ).toBe(true);
    await expect(
      el,
      `${surface}: form control #${i} (${info.meta}) must have a word-bearing accessible name`,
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

    // 2. Inline rename and delete confirmation inputs have explicit programmatic names.
    const row = page.locator('[data-testid="fm-id-row"][data-alias="address1"]');
    await expect(row).toBeVisible();
    await row.locator('[data-testid="fm-id-rename"]').click();
    const renameInput = page.locator('[data-testid="fm-rename-input"]');
    await expect(renameInput).toHaveAccessibleName("New alias for address1");
    await expectAllVisibleFormControlsNamed(page, "inline rename");
    await row.getByRole("button", { name: "Cancel" }).click();

    await row.locator('[data-testid="fm-id-delete"]').click();
    await expect(page.locator('[data-testid="fm-delete-confirm-input"]')).toHaveAccessibleName(
      "Type address1 to confirm deletion",
    );
    await expectAllVisibleFormControlsNamed(page, "delete identity confirmation");
    await page.locator('[data-testid="fm-delete-confirm-cancel"]').click();

    // 3. Create identity form inputs have <label for> associations and visible :focus-visible outline.
    await page.locator('[data-testid="fm-id-create"]').click();
    const createAlias = page.getByRole("textbox", { name: "Alias" });
    const createDesc = page.getByRole("textbox", { name: "Description (optional)" });
    await expect(createAlias).toBeVisible();
    await expect(createDesc).toBeVisible();
    await expectAllVisibleFormControlsNamed(page, "create identity form", 2);
    // Tab from Alias to Description and verify pre-login input :focus-visible outline
    // (previously suppressed by `input, textarea { outline: none; }` in login.css).
    await createAlias.focus();
    await page.keyboard.press("Tab");
    await expect(createDesc).toBeFocused();
    await expectVisibleFocusOutline(createDesc, "pre-login create description input");
    await page.getByRole("button", { name: "Cancel" }).click();

    // 4. Restore identity form inputs have <label for> associations.
    await page.locator('[data-testid="fm-id-restore"]').click();
    await expect(page.getByRole("textbox", { name: "Recovery key" })).toBeVisible();
    await expect(page.getByRole("textbox", { name: "Alias" })).toBeVisible();
    await expect(page.getByRole("textbox", { name: "Description (optional)" })).toBeVisible();
    await expectAllVisibleFormControlsNamed(page, "restore identity form", 3);
    await page.getByRole("button", { name: "Cancel" }).click();

    // 5. Pre-login ImportContactForm (.fm-pre): labels + keyboard-operable checkbox + focus ring.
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
    await expectAllVisibleFormControlsNamed(page, "pre-login import contact modal", 3);

    await importModal
      .getByRole("textbox", { name: "Inbox address" })
      .fill("5kKKaNuU8RXkbZH1J1pzkRRJiGqYJqFFR5rsTBHpAk2y");
    await importModal
      .getByRole("textbox", { name: "Your local label (must be unique)" })
      .fill("kb-verify-contact");

    const importVerifyLabel = importModal.locator('[data-testid="fm-verify-check"]');
    await expect(importVerifyLabel).toBeVisible({ timeout: 5_000 });
    const importCheckbox = importVerifyLabel.getByRole("checkbox");
    await expect(importCheckbox).not.toBeChecked();
    await expect(importVerifyLabel).not.toHaveClass(/\bchecked\b/);

    await importModal.getByRole("textbox", { name: "Description (optional)" }).focus();
    await page.keyboard.press("Tab");
    await expect(importCheckbox).toBeFocused();
    await expectVisibleFocusOutline(importVerifyLabel, "pre-login verify-check label");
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

  test("mailbox labels, ARIA state, Compose combobox, in-app ImportContactForm checkbox, thread toggles, and focus rings", async ({
    page,
  }, testInfo) => {
    await page.goto("/");
    await waitForApp(page);

    await page
      .locator('[data-testid="fm-id-row"][data-alias="address1"] [data-testid="fm-id-open"]')
      .click();
    await page.locator('[data-testid="fm-app"]').waitFor({ timeout: 10_000 });

    // 1. Search input has explicit programmatic accessible name.
    const searchInput = page.getByRole("textbox", { name: "Search messages" });
    await expect(searchInput).toBeVisible();
    await expectAllVisibleFormControlsNamed(page, "mailbox inbox", 1);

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
    const threadRow = page
      .locator('[data-testid="fm-thread-group"]')
      .filter({ hasText: "Lunch tomorrow?" })
      .first();
    await expect(threadRow).toBeVisible();
    await threadRow.click();
    const quoteToggle = page.locator("button.ft-quote-toggle").first();
    await expect(quoteToggle).toBeVisible();
    await expect(quoteToggle).toHaveAttribute("aria-expanded", "false");
    await quoteToggle.click();
    await expect(quoteToggle).toHaveAttribute("aria-expanded", "true");

    // 5. Compose sheet: labeled fields + combobox ARIA (conditional aria-controls,
    //    aria-activedescendant lifecycle, named listbox, keyboard navigation).
    await openNav(page);
    await page.locator('[data-testid="fm-compose-btn"]').click();
    const sheet = page.locator('[data-testid="fm-compose-sheet"]');
    await expect(sheet).toBeVisible();
    const toInput = sheet.getByRole("combobox", { name: "To" });
    await expect(toInput).toBeVisible();
    await expect(sheet.getByRole("textbox", { name: "Subject" })).toBeVisible();
    await expect(sheet.getByRole("textbox", { name: "Message body" })).toBeVisible();
    await expectAllVisibleFormControlsNamed(page, "compose sheet", 3);

    // When collapsed, aria-controls and aria-activedescendant must not dangle.
    await expect(toInput).toHaveAttribute("aria-expanded", "false");
    await expect(toInput).not.toHaveAttribute("aria-controls", /.+/);
    await expect(toInput).not.toHaveAttribute("aria-activedescendant", /.+/);

    await toInput.click();
    await toInput.fill("ali");
    await expect(toInput).toHaveAttribute("aria-expanded", "true");
    await expect(toInput).toHaveAttribute("aria-controls", "fm-compose-autocomplete-list");
    await expect(toInput).not.toHaveAttribute("aria-activedescendant", /.+/);
    await expect(page.getByRole("listbox", { name: "Suggested recipients" })).toBeVisible();

    await toInput.press("ArrowDown");
    await expect(toInput).toHaveAttribute("aria-activedescendant", /^ac-item-\d+$/);
    const activeDesc = (await toInput.getAttribute("aria-activedescendant"))!;
    await expect(page.locator(`#${activeDesc}`)).toBeVisible();

    // ArrowUp back to -1 clears aria-activedescendant; ArrowDown + Enter commits and collapses.
    await toInput.press("ArrowUp");
    await expect(toInput).not.toHaveAttribute("aria-activedescendant", /.+/);
    await toInput.press("ArrowDown");
    await expect(toInput).toHaveAttribute("aria-activedescendant", /^ac-item-\d+$/);
    await toInput.press("Enter");
    await expect(toInput).toHaveAttribute("aria-expanded", "false");
    await expect(toInput).not.toHaveAttribute("aria-controls", /.+/);
    await expect(toInput).not.toHaveAttribute("aria-activedescendant", /.+/);
    await sheet.locator(".sheet-x").click();
    await expect(sheet).toHaveCount(0);

    // 6. Settings: aria-current="page", aria-pressed transitions, explicit labels across
    //    all tabs (including conditional controls), in-app ImportContactForm checkbox
    //    (.fm-app scope), and non-vacuous :focus-visible outline checks on formerly
    //    suppressed targets (textarea, AFT tier button, and in-app .verify-check).
    await page.locator('[data-testid="fm-settings-btn"]').click();
    await expect(page.locator(".fm-set-nav")).toBeVisible();

    const accountNav = page.locator('[data-testid="fm-settings-nav-item"][data-screen="account"]');
    const aftNav = page.locator('[data-testid="fm-settings-nav-item"][data-screen="aft"]');
    await expect(accountNav).toHaveAttribute("aria-current", "page");
    await expect(aftNav).not.toHaveAttribute("aria-current", "page");

    // Account tab: verify Signature textarea (formerly `outline: none` in settings.css
    // and tokens.css) gets a visible :focus-visible outline on keyboard Tab.
    const sigTextarea = page.getByRole("textbox", { name: "Signature" });
    await expect(sigTextarea).toBeVisible();
    // Shift+Tab from the switch immediately below Signature lands keyboard focus
    // directly on the textarea so :focus-visible activates.
    await page.getByRole("switch", { name: "Append signature to new messages" }).focus();
    await page.keyboard.press("Shift+Tab");
    await expect(sigTextarea).toBeFocused();
    await expectVisibleFocusOutline(sigTextarea, "settings Signature textarea");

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

      if (slug === "account") {
        await expectAllVisibleFormControlsNamed(page, "settings:account", 2);
      } else if (slug === "aft") {
        await expectAllVisibleFormControlsNamed(page, "settings:aft", 1);
        const pressedTier = page.locator('[data-testid="fm-aft-tier"][aria-pressed="true"]');
        const unpressedTiers = page.locator('[data-testid="fm-aft-tier"][aria-pressed="false"]');
        await expect(pressedTier).toHaveCount(1);
        expect(await unpressedTiers.count()).toBeGreaterThan(0);

        // Verify former `all: unset` AFT tier button renders a visible :focus-visible ring on Tab.
        const firstTier = page.locator('[data-testid="fm-aft-tier"]').first();
        const secondTier = page.locator('[data-testid="fm-aft-tier"]').nth(1);
        await firstTier.focus();
        await page.keyboard.press("Tab");
        await expect(secondTier).toBeFocused();
        await expectVisibleFocusOutline(secondTier, "AFT tier button (former all:unset)");

        // Click an unpressed tier and verify aria-pressed transfers cleanly.
        const targetTier = unpressedTiers.first();
        const targetTierId = (await targetTier.getAttribute("data-tier"))!;
        await targetTier.click();
        await expect(
          page.locator(`[data-testid="fm-aft-tier"][data-tier="${targetTierId}"]`),
        ).toHaveAttribute("aria-pressed", "true");
        await expect(pressedTier).toHaveCount(1);
      } else if (slug === "inbox") {
        await expectAllVisibleFormControlsNamed(page, "settings:inbox", 1);
        const viewSelect = page.getByRole("combobox", { name: "Thread view" });
        await expect(viewSelect).toBeVisible();
        await viewSelect.selectOption("compact");
      } else if (slug === "contacts") {
        await expect(
          page.getByRole("textbox", { name: "Search contacts and fingerprints" }),
        ).toBeVisible();
        await expectAllVisibleFormControlsNamed(page, "settings:contacts", 1);

        // Open ImportContactForm INSIDE .fm-app (settings.css scope) and verify the
        // verification checkbox is NOT display:none, is Tab-focusable, paints a
        // visible focus outline on .verify-check, and toggles on Space.
        await page.locator('[data-testid="fm-contacts-import-btn"]').click();
        const inAppImport = page.locator('[data-testid="fm-import-contact-modal"]');
        await expect(inAppImport).toBeVisible();
        await inAppImport
          .getByRole("textbox", { name: "Inbox address" })
          .fill("5kKKaNuU8RXkbZH1J1pzkRRJiGqYJqFFR5rsTBHpAk2y");
        await inAppImport
          .getByRole("textbox", { name: "Your local label (must be unique)" })
          .fill("in-app-kb-contact");
        const inAppVerifyLabel = inAppImport.locator('[data-testid="fm-verify-check"]');
        await expect(inAppVerifyLabel).toBeVisible({ timeout: 5_000 });
        const inAppCheckbox = inAppVerifyLabel.getByRole("checkbox");
        await expect(inAppCheckbox).not.toBeChecked();
        await inAppImport.getByRole("textbox", { name: "Description (optional)" }).focus();
        await page.keyboard.press("Tab");
        await expect(inAppCheckbox).toBeFocused();
        await expectVisibleFocusOutline(inAppVerifyLabel, "in-app (.fm-app) verify-check label");
        await page.keyboard.press("Space");
        await expect(inAppCheckbox).toBeChecked();
        await expect(inAppVerifyLabel).toHaveClass(/\bchecked\b/);
        await inAppImport.locator(".modal-x").dispatchEvent("click");
        await expect(inAppImport).toHaveCount(0);
      } else if (slug === "address") {
        await expect(
          page.getByRole("textbox", { name: "Contact address or invite" }),
        ).toBeVisible();
        await expect(
          page.getByRole("textbox", { name: "Contact name (optional)" }),
        ).toBeVisible();
        await expectAllVisibleFormControlsNamed(page, "settings:address", 2);
      } else if (slug === "appearance") {
        await expectAllVisibleFormControlsNamed(page, "settings:appearance", 3);
      } else if (slug === "advanced") {
        // Toggle "Use custom relay" on so the conditional Relay URL input mounts and is verified.
        const relaySwitch = page.getByRole("switch", { name: "Use custom relay" });
        await expect(relaySwitch).toBeVisible();
        await relaySwitch.click();
        await expect(page.getByRole("textbox", { name: "Relay URL" })).toBeVisible();
        await expectAllVisibleFormControlsNamed(page, "settings:advanced", 1);
      }
    }

    // 7. Return to mailbox and verify compact thread row expanders expose deterministic
    //    aria-expanded (oldest collapsed = "false", newest expanded = "true") and toggle.
    await page.locator('[data-testid="fm-settings-back"]').click();
    await expect(page.locator('[data-testid="fm-app"]')).toBeVisible();
    const compactThreadRow = page
      .locator('[data-testid="fm-thread-group"]')
      .filter({ hasText: "Lunch tomorrow?" })
      .first();
    await compactThreadRow.click();
    const expandBtns = page.locator('button[data-testid="fm-thread-expand"]');
    await expect(expandBtns).toHaveCount(3);
    const oldestBtn = expandBtns.first();
    const newestBtn = expandBtns.last();
    await expect(oldestBtn).toHaveAttribute("aria-expanded", "false");
    await expect(newestBtn).toHaveAttribute("aria-expanded", "true");
    await oldestBtn.click();
    await expect(oldestBtn).toHaveAttribute("aria-expanded", "true");
  });
});
