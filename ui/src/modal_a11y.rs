//! Shared accessible dialog hook (`role="dialog"`, `aria-modal="true"`):
//!
//! - Tracks a stack of open dialogs so nested/stacked dialogs (for example
//!   `ImportContactForm` or `ConfirmIdentityPrompt` opened on top of
//!   `SettingsShell` or `ComposeSheet`) only route `Escape` and `Tab` trapping
//!   to the topmost dialog.
//! - Honors `ev.default_prevented()` so inner widgets that consume `Escape`
//!   (such as the Compose "To" autocomplete listbox or the Settings identity
//!   switcher) close themselves before the enclosing dialog closes.
//! - Moves focus into the dialog container (`tabindex="-1"`) on mount if no
//!   descendant already holds focus.
//! - Optionally marks a background container `inert` (refcounted) and clears
//!   `inert` synchronously before restoring focus to the triggering element on
//!   unmount.

use dioxus::prelude::*;

#[cfg(any(target_arch = "wasm32", test))]
mod stack {
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    thread_local! {
        static NEXT_TOKEN: Cell<u64> = const { Cell::new(1) };
        static NEXT_DOM_ID: Cell<u64> = const { Cell::new(1) };
        static DIALOG_STACK: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
        static INERT_COUNTS: RefCell<HashMap<&'static str, usize>> = RefCell::new(HashMap::new());
    }

    pub(super) fn next_dom_id() -> u64 {
        NEXT_DOM_ID.with(|n| {
            let cur = n.get();
            n.set(cur + 1);
            cur
        })
    }

    pub(super) fn push_dialog() -> u64 {
        let token = NEXT_TOKEN.with(|n| {
            let cur = n.get();
            n.set(cur + 1);
            cur
        });
        DIALOG_STACK.with(|s| s.borrow_mut().push(token));
        token
    }

    pub(super) fn pop_dialog(token: u64) {
        DIALOG_STACK.with(|s| s.borrow_mut().retain(|&t| t != token));
    }

    pub(super) fn is_topmost(token: u64) -> bool {
        DIALOG_STACK.with(|s| s.borrow().last().copied() == Some(token))
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(super) fn has_open_dialog() -> bool {
        DIALOG_STACK.with(|s| !s.borrow().is_empty())
    }

    pub(super) fn acquire_inert(id: &'static str) -> bool {
        INERT_COUNTS.with(|m| {
            let mut map = m.borrow_mut();
            let entry = map.entry(id).or_insert(0);
            *entry += 1;
            *entry == 1
        })
    }

    pub(super) fn release_inert(id: &'static str) -> bool {
        INERT_COUNTS.with(|m| {
            let mut map = m.borrow_mut();
            if let Some(count) = map.get_mut(id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(id);
                    return true;
                }
            }
            false
        })
    }
}

#[cfg(target_arch = "wasm32")]
fn set_inert_attr(id: &str, inert: bool) {
    if let Some(el) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id(id))
    {
        if inert {
            let _ = el.set_attribute("inert", "");
        } else {
            let _ = el.remove_attribute("inert");
        }
    }
}

/// Focus an element by its DOM `id` (no-op off wasm32 or if absent).
#[cfg(target_arch = "wasm32")]
pub(crate) fn focus_element_by_id(id: &str) {
    use wasm_bindgen::JsCast;
    if let Some(el) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id(id))
        .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok())
    {
        let _ = el.focus();
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn focus_element_by_id(_id: &str) {}

/// Allocate a mount-unique DOM id with the given prefix so per-row modals
/// (such as `BackupKeyModal`) never collide on `id` if two mount concurrently.
pub(crate) fn unique_dialog_id(prefix: &str) -> String {
    #[cfg(any(target_arch = "wasm32", test))]
    {
        format!("{prefix}-{}", stack::next_dom_id())
    }
    #[cfg(not(any(target_arch = "wasm32", test)))]
    {
        prefix.to_string()
    }
}

/// Check whether `el` is visually rendered and reachable for keyboard focus
/// (neither `hidden`, `inert`, `display: none` on self or any ancestor,
/// `visibility: hidden`/`collapse`, nor inside a collapsed `<details>` body).
#[cfg(target_arch = "wasm32")]
fn is_element_rendered(win: &web_sys::Window, el: &web_sys::HtmlElement) -> bool {
    if el.hidden()
        || el.get_attribute("aria-hidden").as_deref() == Some("true")
        || el.closest("[inert], [hidden]").ok().flatten().is_some()
    {
        return false;
    }
    if let Ok(Some(cs)) = win.get_computed_style(el) {
        let disp = cs.get_property_value("display").unwrap_or_default();
        let vis = cs.get_property_value("visibility").unwrap_or_default();
        if disp == "none" || vis == "hidden" || vis == "collapse" {
            return false;
        }
    }
    let mut prev: web_sys::Element = el.clone().into();
    let mut cur = prev.parent_element();
    while let Some(parent) = cur {
        if let Ok(Some(cs)) = win.get_computed_style(&parent) {
            let disp = cs.get_property_value("display").unwrap_or_default();
            if disp == "none" {
                return false;
            }
        }
        if parent.tag_name().eq_ignore_ascii_case("DETAILS")
            && !parent.has_attribute("open")
            && !prev.tag_name().eq_ignore_ascii_case("SUMMARY")
        {
            return false;
        }
        prev = parent;
        cur = prev.parent_element();
    }
    true
}

/// Attach stacked-dialog `Tab`/`Shift+Tab` focus trapping, `Escape` dismissal,
/// initial focus entry, optional background `inert` refcounting, and opener
/// focus restoration to the dialog element with DOM id `dialog_id`.
pub(crate) fn use_dialog_a11y(
    dialog_id: impl Into<String>,
    on_close: EventHandler<()>,
    escape_blocked: Option<Signal<bool>>,
    inert_target_id: Option<&'static str>,
) {
    let dialog_id = dialog_id.into();
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (dialog_id, on_close, escape_blocked, inert_target_id);
    }

    #[cfg(target_arch = "wasm32")]
    {
        use std::cell::RefCell;
        use std::rc::Rc;
        use wasm_bindgen::JsCast;
        use wasm_bindgen::closure::Closure;

        type KeydownClosure = Closure<dyn FnMut(web_sys::KeyboardEvent)>;
        type KeydownListenerSlot = Rc<RefCell<Option<KeydownClosure>>>;

        let (token, opener): (u64, Option<web_sys::HtmlElement>) = use_hook(|| {
            let active = web_sys::window().and_then(|w| w.document()).and_then(|d| {
                let el = d.active_element()?;
                let el_node: &web_sys::Node = el.as_ref();
                let is_body = d.body().is_some_and(|b| {
                    <web_sys::HtmlElement as AsRef<web_sys::Node>>::as_ref(&b) == el_node
                });
                if is_body {
                    None
                } else {
                    el.dyn_into::<web_sys::HtmlElement>().ok()
                }
            });
            let tok = stack::push_dialog();
            if let Some(target_id) = inert_target_id
                && stack::acquire_inert(target_id)
            {
                set_inert_attr(target_id, true);
            }
            (tok, active)
        });

        // Move focus into the dialog container on first mount if a child did
        // not already take focus.
        let mut did_initial_focus = use_signal(|| false);
        let effect_dialog_id = dialog_id.clone();
        use_effect(move || {
            if *did_initial_focus.peek() {
                return;
            }
            if let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Some(dialog) = doc.get_element_by_id(&effect_dialog_id)
            {
                did_initial_focus.set(true);
                let active_in_dialog = doc
                    .active_element()
                    .is_some_and(|a| dialog.contains(Some(a.as_ref())));
                if !active_in_dialog && let Ok(dlg_html) = dialog.dyn_into::<web_sys::HtmlElement>()
                {
                    let _ = dlg_html.focus();
                }
            }
        });

        let listener_slot: KeydownListenerSlot = use_hook(|| {
            let slot: KeydownListenerSlot = Rc::new(RefCell::new(None));
            let listener_dialog_id = dialog_id.clone();
            let selector = format!(
                "#{listener_dialog_id} button:not([disabled]), \
                 #{listener_dialog_id} a[href], \
                 #{listener_dialog_id} summary, \
                 #{listener_dialog_id} input:not([disabled]):not([type=\"hidden\"]), \
                 #{listener_dialog_id} textarea:not([disabled]), \
                 #{listener_dialog_id} select:not([disabled]), \
                 #{listener_dialog_id} [tabindex]:not([tabindex=\"-1\"])"
            );

            let closure = Closure::wrap(Box::new(move |ev: web_sys::KeyboardEvent| {
                if ev.is_composing() || ev.default_prevented() || !stack::is_topmost(token) {
                    return;
                }
                let key = ev.key();
                if key == "Escape" {
                    if !ev.repeat() && escape_blocked.is_none_or(|sig| !*sig.peek()) {
                        ev.prevent_default();
                        on_close.call(());
                    }
                    return;
                }
                if key != "Tab" || ev.ctrl_key() || ev.alt_key() || ev.meta_key() {
                    return;
                }
                let Some(win) = web_sys::window() else {
                    return;
                };
                let Some(doc) = win.document() else {
                    return;
                };
                let Some(dialog) = doc.get_element_by_id(&listener_dialog_id) else {
                    return;
                };
                let Ok(nodes) = doc.query_selector_all(&selector) else {
                    return;
                };
                let mut focusables: Vec<web_sys::HtmlElement> = Vec::new();
                for i in 0..nodes.length() {
                    let Some(node) = nodes.item(i) else {
                        continue;
                    };
                    let Ok(el) = node.dyn_into::<web_sys::HtmlElement>() else {
                        continue;
                    };
                    if el.tab_index() < 0 || !is_element_rendered(&win, &el) {
                        continue;
                    }
                    focusables.push(el);
                }

                if focusables.is_empty() {
                    ev.prevent_default();
                    if let Ok(dlg) = dialog.dyn_into::<web_sys::HtmlElement>() {
                        let _ = dlg.focus();
                    }
                    return;
                }

                let active = doc.active_element();
                let active_in_dialog = active
                    .as_ref()
                    .is_some_and(|a| dialog.contains(Some(a.as_ref())));
                let first = &focusables[0];
                let last = &focusables[focusables.len() - 1];

                if !active_in_dialog {
                    ev.prevent_default();
                    let target = if ev.shift_key() { last } else { first };
                    let _ = target.focus();
                    return;
                }

                if let Some(active_el) = active {
                    let active_node: &web_sys::Node = active_el.as_ref();
                    let dialog_node: &web_sys::Node = dialog.as_ref();
                    let active_is_focusable = focusables.iter().any(|f| {
                        let f_node: &web_sys::Node = f.as_ref();
                        f_node == active_node
                    });
                    if active_node == dialog_node || !active_is_focusable {
                        ev.prevent_default();
                        let target = if ev.shift_key() { last } else { first };
                        let _ = target.focus();
                    } else if ev.shift_key() {
                        if active_node == first.as_ref() {
                            ev.prevent_default();
                            let _ = last.focus();
                        }
                    } else if active_node == last.as_ref() {
                        ev.prevent_default();
                        let _ = first.focus();
                    }
                }
            }) as Box<dyn FnMut(web_sys::KeyboardEvent)>);

            if let Some(win) = web_sys::window() {
                let _ = win
                    .add_event_listener_with_callback("keydown", closure.as_ref().unchecked_ref());
            }
            *slot.borrow_mut() = Some(closure);
            slot
        });

        use_drop(move || {
            stack::pop_dialog(token);
            if let Some(closure) = listener_slot.borrow_mut().take()
                && let Some(win) = web_sys::window()
            {
                let _ = win.remove_event_listener_with_callback(
                    "keydown",
                    closure.as_ref().unchecked_ref(),
                );
            }
            if let Some(target_id) = inert_target_id
                && stack::release_inert(target_id)
            {
                set_inert_attr(target_id, false);
            }
            if let Some(el) = opener
                && el.is_connected()
                && let Some(win) = web_sys::window()
            {
                let is_disabled = el.has_attribute("disabled");
                if !is_disabled && is_element_rendered(&win, &el) {
                    let _ = el.focus();
                } else if el.closest("#fm-sidebar-nav").ok().flatten().is_some() {
                    // On mobile, opening Compose/Settings from the off-canvas
                    // drawer closes the drawer (`visibility: hidden`), so
                    // restore focus to the visible hamburger button instead of
                    // letting focus drop to `document.body`. When closing
                    // `SettingsShell`, `Topbar` removes `disabled` on
                    // `#fm-hamburger-btn` when Dioxus flushes edits right after
                    // `use_drop`, so defer focus to a microtask if still disabled.
                    let hamburger_disabled = win
                        .document()
                        .and_then(|d| d.get_element_by_id("fm-hamburger-btn"))
                        .is_some_and(|btn| btn.has_attribute("disabled"));
                    if hamburger_disabled {
                        wasm_bindgen_futures::spawn_local(async {
                            if !stack::has_open_dialog() {
                                focus_element_by_id("fm-hamburger-btn");
                            }
                        });
                    } else {
                        focus_element_by_id("fm-hamburger-btn");
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{stack, unique_dialog_id};

    #[test]
    fn stacked_dialogs_route_only_to_topmost_and_pop_cleanly() {
        assert!(!stack::has_open_dialog());
        let outer = stack::push_dialog();
        assert!(stack::has_open_dialog());
        assert!(stack::is_topmost(outer));

        let inner = stack::push_dialog();
        assert!(!stack::is_topmost(outer));
        assert!(stack::is_topmost(inner));

        stack::pop_dialog(inner);
        assert!(stack::has_open_dialog());
        assert!(stack::is_topmost(outer));
        assert!(!stack::is_topmost(inner));

        stack::pop_dialog(outer);
        assert!(!stack::is_topmost(outer));
        assert!(!stack::has_open_dialog());
    }

    #[test]
    fn out_of_order_and_unknown_dialog_pops_preserve_topmost() {
        let outer = stack::push_dialog();
        let inner = stack::push_dialog();
        // Popping an unknown token is a no-op.
        stack::pop_dialog(u64::MAX);
        assert!(stack::is_topmost(inner));
        // Popping outer before inner keeps inner topmost.
        stack::pop_dialog(outer);
        assert!(stack::is_topmost(inner));
        // Popping outer again is a safe no-op.
        stack::pop_dialog(outer);
        assert!(stack::is_topmost(inner));
        stack::pop_dialog(inner);
        assert!(!stack::is_topmost(inner));
    }

    #[test]
    fn inert_refcount_sets_on_first_and_clears_on_last() {
        const TARGET_A: &str = "test-inert-target-a";
        const TARGET_B: &str = "test-inert-target-b";
        assert!(stack::acquire_inert(TARGET_A));
        assert!(stack::acquire_inert(TARGET_B));
        assert!(!stack::acquire_inert(TARGET_A));
        // Releasing B clears B without affecting A.
        assert!(stack::release_inert(TARGET_B));
        assert!(!stack::release_inert(TARGET_A));
        assert!(stack::release_inert(TARGET_A));
        assert!(!stack::release_inert(TARGET_A));
    }

    #[test]
    fn unique_dialog_ids_are_distinct() {
        let a = unique_dialog_id("fm-backup-key-dialog");
        let b = unique_dialog_id("fm-backup-key-dialog");
        assert_ne!(a, b);
        assert!(a.starts_with("fm-backup-key-dialog-"));
    }
}
