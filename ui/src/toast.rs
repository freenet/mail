//! Hardened toast notification subsystem.
//!
//! # Design
//!
//! Replaces the old `Signal<Option<String>>` with `Signal<Vec<Toast>>` where
//! each [`Toast`] carries:
//! - a monotonic [`ToastId`] so stale-clear tasks only remove the toast they
//!   originally captured (solves the "rapid successive toasts clear each
//!   other" race from #161),
//! - a [`ToastLevel`] that controls TTL and ARIA semantics,
//! - a TTL: 2 s for `Info`/`Success`, 8 s for `Warning`/`Error`.
//!
//! # Queue semantics
//!
//! Multiple toasts can be in flight simultaneously. [`push_toast`] appends to
//! the queue; the TTL auto-dismiss timer is started with
//! `dioxus_core::spawn_forever` (root-scoped, so it survives the pushing
//! component unmounting — #290) and inlines its own id-keyed `retain`, mutating
//! the captured queue Signal directly rather than calling [`dismiss_toast`]
//! (which reads `use_context` and would resolve no component scope from a
//! detached root task). [`dismiss_toast`] is the component-scoped path wired to
//! the "✕" button in [`ToastView`]. Both remove only the captured id, so a
//! newer toast at the same Vec index is never cleared (#161).
//!
//! # ARIA
//!
//! [`ToastView`] keeps two sibling live-region containers permanently mounted
//! inside `.toast-stack` so screen readers (such as Firefox + NVDA) register
//! them before the first toast arrives:
//! - `Info` / `Success` render inside a `role="status" aria-live="polite" aria-atomic="false"` region.
//! - `Error` / `Warning` render inside a `role="alert" aria-live="assertive" aria-atomic="false"` region.
//!
//! Individual `.toast` cards do not repeat a nested `role` attribute.

use std::sync::atomic::{AtomicU64, Ordering};

use dioxus::prelude::*;

use crate::testid;

// ────────────────────────────────────────────────────────────────────────────
// Public types
// ────────────────────────────────────────────────────────────────────────────

/// Opaque, monotonically-increasing id assigned to each toast at creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ToastId(u64);

impl ToastId {
    fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

/// Severity / intent of a toast notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ToastLevel {
    /// Neutral informational notice (e.g. "Archived"). TTL: 2 s.
    Info,
    /// Successful operation (e.g. "Sent"). TTL: 2 s.
    Success,
    /// Non-fatal warning. TTL: 8 s.
    Warning,
    /// Operation failed; requires user attention. TTL: 8 s.
    Error,
}

impl ToastLevel {
    /// Auto-dismiss delay in milliseconds.
    pub(crate) fn ttl_ms(self) -> u32 {
        match self {
            ToastLevel::Info | ToastLevel::Success => 2_200,
            ToastLevel::Warning | ToastLevel::Error => 8_000,
        }
    }

    /// The ARIA `role` attribute value for this level.
    pub(crate) fn aria_role(self) -> &'static str {
        match self {
            ToastLevel::Error | ToastLevel::Warning => "alert",
            ToastLevel::Info | ToastLevel::Success => "status",
        }
    }

    /// CSS class suffix appended to `"toast toast--"` for level-specific
    /// colour coding.
    pub(crate) fn css_modifier(self) -> &'static str {
        match self {
            ToastLevel::Info => "info",
            ToastLevel::Success => "success",
            ToastLevel::Warning => "warning",
            ToastLevel::Error => "error",
        }
    }
}

/// A single in-flight toast.
#[derive(Clone, Debug)]
pub(crate) struct Toast {
    pub(crate) id: ToastId,
    pub(crate) message: String,
    pub(crate) level: ToastLevel,
}

// ────────────────────────────────────────────────────────────────────────────
// Context alias
// ────────────────────────────────────────────────────────────────────────────

/// Type alias for the context signal that holds the active toast queue.
pub(crate) type ToastQueue = Signal<Vec<Toast>>;

// ────────────────────────────────────────────────────────────────────────────
// Public helpers callable from any component
// ────────────────────────────────────────────────────────────────────────────

/// Push a new toast onto the queue and schedule its auto-dismiss after
/// [`ToastLevel::ttl_ms`] milliseconds.
///
/// Returns the [`ToastId`] assigned to the new toast; callers that want to
/// dismiss it early can pass the id to [`dismiss_toast`].
pub(crate) fn push_toast(message: impl Into<String>, level: ToastLevel) -> ToastId {
    // Outside a component scope (a detached task) there is no context to
    // read, and reading it panicked the task, silently losing the toast.
    // Such a caller should use `push_toast_detached`; this falls back to
    // the root queue and says so.
    let in_scope =
        in_component(dioxus::core::Runtime::try_current().and_then(|rt| rt.try_current_scope_id()));
    if in_scope && let Some(queue) = dioxus::core::try_consume_context::<ToastQueue>() {
        return push_toast_to(queue, message, level);
    }
    let message = message.into();
    crate::log::error(
        format!("push_toast called outside a component; using the root queue: {message}"),
        None,
    );
    debug_assert!(
        !in_scope,
        "push_toast in a scope with no toast queue: {message}"
    );
    push_toast_detached(message, level).unwrap_or_else(ToastId::next)
}

/// Whether code running in `scope` is inside the app's component tree,
/// where the app's context (the toast queue) is visible. Dioxus wraps the
/// app in its own root, suspense and error-boundary scopes; `spawn_forever`
/// runs tasks in that root (`ScopeId::ROOT`), which sits above the app and
/// cannot see its context, so it counts as outside, like no scope at all.
fn in_component(scope: Option<dioxus::core::ScopeId>) -> bool {
    use dioxus::core::ScopeId;
    scope.is_some_and(|id| {
        ![
            ScopeId::ROOT,
            ScopeId::ROOT_SUSPENSE_BOUNDARY,
            ScopeId::ROOT_ERROR_BOUNDARY,
        ]
        .contains(&id)
    })
}

thread_local! {
    /// The app root's queue, for tasks that run outside the component tree.
    static ROOT_QUEUE: std::cell::Cell<Option<ToastQueue>> = const { std::cell::Cell::new(None) };
}

/// Remember the app root's queue (set where the root provides it).
pub(crate) fn set_root_queue(queue: ToastQueue) {
    ROOT_QUEUE.with(|q| q.set(Some(queue)));
}

/// [`push_toast`] from a detached task (`spawn_forever`, the node loop),
/// where `use_context` cannot find the queue: pushes onto the app root's
/// queue. `None` before the root has rendered.
pub(crate) fn push_toast_detached(
    message: impl Into<String>,
    level: ToastLevel,
) -> Option<ToastId> {
    ROOT_QUEUE
        .with(|q| q.get())
        .map(|queue| push_toast_to(queue, message, level))
}

/// [`push_toast`] onto a queue captured earlier. For code that runs outside
/// the component tree, such as a detached task, where `use_context` cannot
/// find the queue: capture it with `use_context::<ToastQueue>()` while still
/// in a component scope, and push here later.
pub(crate) fn push_toast_to(
    mut queue: ToastQueue,
    message: impl Into<String>,
    level: ToastLevel,
) -> ToastId {
    let id = ToastId::next();
    let toast = Toast {
        id,
        message: message.into(),
        level,
    };
    queue.write().push(toast);

    // Spawn a TTL timer. It captures the id and only removes *this* toast,
    // so a newer toast that happens to sit at the same index is never cleared.
    //
    // spawn_forever, not spawn (#290): the "Sent" toast is pushed from the
    // compose component, whose send handler then navigates away and unmounts
    // it. A bare spawn() ties the TTL future to that scope and cancels it on
    // unmount, so the toast never auto-dismissed and stuck on screen forever.
    // spawn_forever detaches the timer so it outlives the pushing component.
    //
    // The queue Signal is Copy and captured by value, so the detached task
    // mutates it directly instead of re-reading use_context (which would read
    // the wrong scope's context outside the component tree).
    let ttl = level.ttl_ms();
    let _task = dioxus_core::spawn_forever(async move {
        gloo_timers::future::TimeoutFuture::new(ttl).await;
        queue.write().retain(|t| t.id != id);
    });

    id
}

/// Push a toast with no auto-dismiss, for a state that lasts until the
/// caller ends it (e.g. "Deleting…" until the node has stored the delete).
/// The caller removes it with [`dismiss_toast_in`]; the user can dismiss it
/// at any time.
pub(crate) fn push_sticky_toast_to(
    mut queue: ToastQueue,
    message: impl Into<String>,
    level: ToastLevel,
) -> ToastId {
    let id = ToastId::next();
    queue.write().push(Toast {
        id,
        message: message.into(),
        level,
    });
    id
}

/// [`push_sticky_toast_to`] from a detached task, onto the app root's queue
/// (see [`push_toast_detached`]). `None` before the root has rendered.
pub(crate) fn push_sticky_toast_detached(
    message: impl Into<String>,
    level: ToastLevel,
) -> Option<ToastId> {
    ROOT_QUEUE
        .with(|q| q.get())
        .map(|queue| push_sticky_toast_to(queue, message, level))
}

/// Change the text of a toast still on screen, from a detached task. A toast
/// the user already dismissed stays dismissed.
pub(crate) fn update_toast_detached(id: ToastId, message: impl Into<String>) {
    if let Some(mut queue) = ROOT_QUEUE.with(|q| q.get())
        && let Some(toast) = queue.write().iter_mut().find(|t| t.id == id)
    {
        toast.message = message.into();
    }
}

/// [`dismiss_toast`] from a detached task, on the app root's queue.
pub(crate) fn dismiss_toast_detached(id: ToastId) {
    if let Some(queue) = ROOT_QUEUE.with(|q| q.get()) {
        dismiss_toast_in(queue, id);
    }
}

/// Remove a toast by id. Silently no-ops if the id is no longer in the queue
/// (already dismissed or expired).
pub(crate) fn dismiss_toast(id: ToastId) {
    dismiss_toast_in(use_context::<ToastQueue>(), id);
}

/// [`dismiss_toast`] on a queue captured earlier (see [`push_toast_to`]).
pub(crate) fn dismiss_toast_in(mut queue: ToastQueue, id: ToastId) {
    queue.write().retain(|t| t.id != id);
}

// ────────────────────────────────────────────────────────────────────────────
// ToastView component
// ────────────────────────────────────────────────────────────────────────────

/// Renders all active toasts stacked above the bottom of the viewport.
/// Keeps sibling polite (`role="status"`) and assertive (`role="alert"`) live
/// regions permanently mounted even when the queue is empty so screen readers
/// reliably announce newly pushed notifications.
#[allow(non_snake_case)]
pub(crate) fn ToastView() -> Element {
    let queue = use_context::<ToastQueue>();
    let toasts: Vec<Toast> = queue.read().clone();
    let polite_toasts: Vec<Toast> = toasts
        .iter()
        .rev()
        .filter(|t| t.level.aria_role() == "status")
        .cloned()
        .collect();
    let assertive_toasts: Vec<Toast> = toasts
        .iter()
        .rev()
        .filter(|t| t.level.aria_role() == "alert")
        .cloned()
        .collect();

    rsx! {
        div {
            class: "toast-stack",
            div {
                class: "toast-live-region",
                role: "status",
                "aria-live": "polite",
                "aria-atomic": "false",
                {
                    polite_toasts.into_iter().map(|t| {
                        let id = t.id;
                        let modifier = t.level.css_modifier();
                        let msg = t.message;
                        rsx! {
                            div {
                                key: "{id.0}",
                                class: "toast toast--{modifier}",
                                "data-testid": testid::FM_TOAST,
                                span { class: "pulse-dot", "aria-hidden": "true" }
                                span { class: "toast-msg", "{msg}" }
                                button {
                                    r#type: "button",
                                    class: "toast-dismiss",
                                    "aria-label": "Dismiss",
                                    onclick: move |_| dismiss_toast(id),
                                    span { "aria-hidden": "true", "✕" }
                                }
                            }
                        }
                    })
                }
            }
            div {
                class: "toast-live-region",
                role: "alert",
                "aria-live": "assertive",
                "aria-atomic": "false",
                {
                    assertive_toasts.into_iter().map(|t| {
                        let id = t.id;
                        let modifier = t.level.css_modifier();
                        let msg = t.message;
                        rsx! {
                            div {
                                key: "{id.0}",
                                class: "toast toast--{modifier}",
                                "data-testid": testid::FM_TOAST,
                                span { class: "pulse-dot", "aria-hidden": "true" }
                                span { class: "toast-msg", "{msg}" }
                                button {
                                    r#type: "button",
                                    class: "toast-dismiss",
                                    "aria-label": "Dismiss",
                                    onclick: move |_| dismiss_toast(id),
                                    span { "aria-hidden": "true", "✕" }
                                }
                            }
                        }
                    })
                }
            }
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Tests
// ────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod scope_tests {
    use super::in_component;
    use dioxus::core::ScopeId;

    /// A `spawn_forever` task runs in Dioxus's root scope, above the app,
    /// where the toast queue is not visible: that must count as outside the
    /// component tree, or the `debug_assert` in `push_toast` fires.
    #[test]
    fn the_root_scopes_spawn_forever_uses_are_outside_the_app() {
        assert!(!in_component(None));
        assert!(!in_component(Some(ScopeId::ROOT)));
        assert!(!in_component(Some(ScopeId::ROOT_SUSPENSE_BOUNDARY)));
        assert!(!in_component(Some(ScopeId::ROOT_ERROR_BOUNDARY)));
        assert!(in_component(Some(ScopeId::APP)));
        assert!(in_component(Some(ScopeId(ScopeId::APP.0 + 5))));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_toast_outside_a_component_does_not_panic() {
        // No Dioxus runtime at all here, as in a detached task with no
        // scope: `use_context` panicked in this situation.
        let _ = push_toast("from a detached task", ToastLevel::Error);
    }

    #[test]
    fn toast_id_is_monotonically_increasing() {
        let a = ToastId::next();
        let b = ToastId::next();
        let c = ToastId::next();
        assert!(a.0 < b.0, "ids must be strictly increasing");
        assert!(b.0 < c.0, "ids must be strictly increasing");
    }

    #[test]
    fn toast_id_unique_across_calls() {
        let ids: Vec<_> = (0..100).map(|_| ToastId::next()).collect();
        let mut sorted = ids.clone();
        sorted.dedup_by_key(|i| i.0);
        assert_eq!(ids.len(), sorted.len(), "all 100 ids must be distinct");
    }

    #[test]
    fn info_success_have_short_ttl() {
        assert!(ToastLevel::Info.ttl_ms() <= 2_500);
        assert!(ToastLevel::Success.ttl_ms() <= 2_500);
    }

    #[test]
    fn error_warning_have_long_ttl() {
        assert!(ToastLevel::Error.ttl_ms() >= 5_000);
        assert!(ToastLevel::Warning.ttl_ms() >= 5_000);
    }

    #[test]
    fn error_warning_use_alert_role() {
        assert_eq!(ToastLevel::Error.aria_role(), "alert");
        assert_eq!(ToastLevel::Warning.aria_role(), "alert");
    }

    #[test]
    fn info_success_use_status_role() {
        assert_eq!(ToastLevel::Info.aria_role(), "status");
        assert_eq!(ToastLevel::Success.aria_role(), "status");
    }

    #[test]
    fn dismiss_removes_only_matching_id() {
        // Build a tiny queue by hand — no Dioxus runtime needed.
        let t1 = Toast {
            id: ToastId(1001),
            message: "a".into(),
            level: ToastLevel::Info,
        };
        let t2 = Toast {
            id: ToastId(1002),
            message: "b".into(),
            level: ToastLevel::Error,
        };
        let t3 = Toast {
            id: ToastId(1003),
            message: "c".into(),
            level: ToastLevel::Success,
        };
        let mut queue = vec![t1, t2, t3];
        queue.retain(|t| t.id != ToastId(1002));
        assert_eq!(queue.len(), 2);
        assert!(queue.iter().all(|t| t.id != ToastId(1002)));
    }

    #[test]
    fn stale_clear_is_a_noop_when_id_absent() {
        let t = Toast {
            id: ToastId(999),
            message: "x".into(),
            level: ToastLevel::Info,
        };
        let mut queue = vec![t];
        // Simulate a stale-clear with an old id that no longer exists.
        queue.retain(|t| t.id != ToastId(42));
        assert_eq!(queue.len(), 1, "queue must not shrink when id is absent");
    }
}
