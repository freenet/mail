//! Static accessibility audit for RSX `button { ... }` elements in `ui/src/`.
//!
//! Guards freenet/mail#388: screen readers (e.g. Firefox + NVDA) compute a
//! button's accessible name from its text content, NOT from `title:`. An
//! icon-only or symbol-only button (like `"✕"`, `"✎"`, `"↓"`, `"↗"`, `"🗑"`,
//! or an empty `role="switch"` button) without `aria-label` or
//! `aria-labelledby` is announced as a raw Unicode symbol ("Symbol 2715") or
//! an unnamed "button".

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
struct ButtonViolation {
    file: String,
    line: usize,
    reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Ident(String),
    Str(String), // raw inner text (with \u{...} escapes still raw)
    LBrace,
    RBrace,
    LParen,
    RParen,
    Colon,
    Comma,
    Other(char),
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    line: usize,
}

/// Minimal Rust/RSX lexer that handles line/block comments, normal/raw string
/// literals, and char literals so braces and keywords inside comments/strings
/// never confuse the scanner.
fn lex(src: &str) -> Vec<Token> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut line = 1usize;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];
        // Whitespace
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment (nested)
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal: r"..." or r#"..."#
        if b == b'r' && i + 1 < len && (bytes[i + 1] == b'"' || bytes[i + 1] == b'#') {
            let start_line = line;
            let mut j = i + 1;
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                j += 1;
                let content_start = j;
                while j < len {
                    if bytes[j] == b'\n' {
                        line += 1;
                        j += 1;
                    } else if bytes[j] == b'"' {
                        let mut k = j + 1;
                        let mut matched = 0usize;
                        while matched < hashes && k < len && bytes[k] == b'#' {
                            matched += 1;
                            k += 1;
                        }
                        if matched == hashes {
                            tokens.push(Token {
                                kind: TokenKind::Str(src[content_start..j].to_string()),
                                line: start_line,
                            });
                            i = k;
                            break;
                        }
                        j += 1;
                    } else {
                        j += 1;
                    }
                }
                if i < j {
                    i = len;
                }
                continue;
            }
        }
        // Normal string literal
        if b == b'"' {
            let start_line = line;
            i += 1;
            let content_start = i;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        line += 1;
                    }
                    i += 2;
                } else if bytes[i] == b'"' {
                    tokens.push(Token {
                        kind: TokenKind::Str(src[content_start..i].to_string()),
                        line: start_line,
                    });
                    i += 1;
                    break;
                } else {
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
            }
            continue;
        }
        // Char literal vs lifetime: `'x'` or `'\u{...}'`
        if b == b'\'' {
            let next = i + 1;
            if next < len && bytes[next] == b'\\' {
                // Escaped char literal: scan until closing `'`
                let mut j = next + 2;
                while j < len && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < len && bytes[j] == b'\'' {
                    tokens.push(Token {
                        kind: TokenKind::Other('\''),
                        line,
                    });
                    i = j + 1;
                    continue;
                }
            } else if next < len {
                // Single UTF-8 char literal `'c'`
                if let Some(ch) = src[next..].chars().next() {
                    let after = next + ch.len_utf8();
                    if after < len && bytes[after] == b'\'' {
                        tokens.push(Token {
                            kind: TokenKind::Other('\''),
                            line,
                        });
                        i = after + 1;
                        continue;
                    }
                }
            }
            tokens.push(Token {
                kind: TokenKind::Other('\''),
                line,
            });
            i += 1;
            continue;
        }
        // Raw identifier `r#type`
        if b == b'r'
            && i + 2 < len
            && bytes[i + 1] == b'#'
            && (bytes[i + 2].is_ascii_alphabetic() || bytes[i + 2] == b'_')
        {
            let start = i;
            i += 2;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Ident(src[start..i].to_string()),
                line,
            });
            continue;
        }
        // Identifier
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Ident(src[start..i].to_string()),
                line,
            });
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        let kind = match ch {
            '{' => TokenKind::LBrace,
            '}' => TokenKind::RBrace,
            '(' => TokenKind::LParen,
            ')' => TokenKind::RParen,
            ':' => TokenKind::Colon,
            ',' => TokenKind::Comma,
            other => TokenKind::Other(other),
        };
        tokens.push(Token { kind, line });
        i += ch.len_utf8();
    }

    tokens
}

/// Find the matching `}` for the `{` at `open_idx`.
fn find_matching_brace(tokens: &[Token], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        match tok.kind {
            TokenKind::LBrace => depth += 1,
            TokenKind::RBrace => {
                depth -= 1;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

/// Decode `\u{...}` escapes in a Rust string literal so symbol-only escapes like
/// `"\u{2715}"` or `"\u{2630}"` are inspected as their actual Unicode characters.
fn unescape_unicode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.peek().copied() {
                Some('u') => {
                    chars.next();
                    if chars.peek() == Some(&'{') {
                        chars.next();
                        let mut hex = String::new();
                        for h in chars.by_ref() {
                            if h == '}' {
                                break;
                            }
                            if h != '_' {
                                hex.push(h);
                            }
                        }
                        if let Some(decoded) =
                            u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                        {
                            out.push(decoded);
                        }
                    }
                }
                Some('n') => {
                    chars.next();
                    out.push('\n');
                }
                Some('t') => {
                    chars.next();
                    out.push('\t');
                }
                Some('r') => {
                    chars.next();
                    out.push('\r');
                }
                Some(esc) => {
                    chars.next();
                    out.push(esc);
                }
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Returns true if an RSX string literal carries meaningful accessible text:
/// either at least one alphanumeric literal character (outside `{...}` format
/// holes) or a `{expr}` interpolation (like `"{label}"` or `"{alias}"`).
/// Pure symbols (`"✕"`, `"✎"`, `"↓"`, `"↗"`, `"🗑"`, `"\u{2630}"`, `"✓"`, `"…"`)
/// return `false`.
fn string_has_accessible_text(raw: &str) -> bool {
    let decoded = unescape_unicode(raw);
    let mut chars = decoded.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '{' {
            if chars.peek() == Some(&'{') {
                chars.next();
                continue;
            }
            // Format interpolation `{expr}` inside RSX text node.
            let mut inner = String::new();
            for h in chars.by_ref() {
                if h == '}' {
                    break;
                }
                inner.push(h);
            }
            if !inner.trim().is_empty() {
                return true;
            }
        } else if c == '}' && chars.peek() == Some(&'}') {
            chars.next();
        } else if c.is_alphanumeric() {
            return true;
        }
    }
    false
}

/// Check whether an RSX element body (`tokens[body_start..body_end]`) has an
/// explicit non-empty `aria-label` or `aria-labelledby` attribute at its own
/// top level (not inside nested elements or expressions).
fn has_direct_aria_name(body: &[Token]) -> bool {
    let mut i = 0;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    while i < body.len() {
        match &body[i].kind {
            TokenKind::LBrace => brace_depth += 1,
            TokenKind::RBrace => brace_depth = brace_depth.saturating_sub(1),
            TokenKind::LParen => paren_depth += 1,
            TokenKind::RParen => paren_depth = paren_depth.saturating_sub(1),
            TokenKind::Str(s)
                if brace_depth == 0
                    && paren_depth == 0
                    && (s == "aria-label" || s == "aria-labelledby")
                    && i + 2 < body.len()
                    && matches!(body[i + 1].kind, TokenKind::Colon) =>
            {
                // Ensure a literal aria-label is not empty or symbol-only.
                match &body[i + 2].kind {
                    TokenKind::Str(val) => {
                        if string_has_accessible_text(val) {
                            return true;
                        }
                    }
                    _ => {
                        // Dynamic expression (e.g. `format!(...)` or identifier).
                        return true;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Check whether a nested RSX element (like `span { "aria-hidden": "true", ... }`)
/// is marked `aria-hidden: "true"` at its top level.
fn is_aria_hidden(body: &[Token]) -> bool {
    let mut i = 0;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    while i < body.len() {
        match &body[i].kind {
            TokenKind::LBrace => brace_depth += 1,
            TokenKind::RBrace => brace_depth = brace_depth.saturating_sub(1),
            TokenKind::LParen => paren_depth += 1,
            TokenKind::RParen => paren_depth = paren_depth.saturating_sub(1),
            TokenKind::Str(s)
                if brace_depth == 0
                    && paren_depth == 0
                    && s == "aria-hidden"
                    && i + 2 < body.len()
                    && matches!(body[i + 1].kind, TokenKind::Colon)
                    && (matches!(&body[i + 2].kind, TokenKind::Str(v) if v == "true")
                        || matches!(&body[i + 2].kind, TokenKind::Ident(v) if v == "true")) =>
            {
                return true;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Skip the value expression of a `key: value,` attribute inside an RSX element
/// starting at `val_start`, returning the index of the next sibling item.
fn skip_attribute_value(body: &[Token], mut i: usize) -> usize {
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    while i < body.len() {
        match &body[i].kind {
            TokenKind::LBrace => brace_depth += 1,
            TokenKind::RBrace => {
                if brace_depth == 0 {
                    return i;
                }
                brace_depth -= 1;
            }
            TokenKind::LParen => paren_depth += 1,
            TokenKind::RParen => paren_depth = paren_depth.saturating_sub(1),
            TokenKind::Comma if brace_depth == 0 && paren_depth == 0 => {
                return i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    i
}

/// Returns true if an RSX element body contains accessible (non-aria-hidden)
/// child text or child text expressions. Attribute values (`title:`, `class:`,
/// `onclick:`, etc.) are skipped so `title: "Remove contact"` does NOT satisfy
/// this check.
fn element_has_accessible_child_text(body: &[Token]) -> bool {
    let mut i = 0;
    while i < body.len() {
        // 1. Attribute assignment: `ident: expr,` or `"attr-name": expr,`
        let is_attr = matches!(&body[i].kind, TokenKind::Ident(_) | TokenKind::Str(_))
            && i + 1 < body.len()
            && matches!(body[i + 1].kind, TokenKind::Colon)
            && !matches!(
                body.get(i + 2).map(|t| &t.kind),
                Some(TokenKind::Colon) // skip `path::to`
            );
        if is_attr {
            i = skip_attribute_value(body, i + 2);
            continue;
        }

        // 2. Direct string literal child: `"Save"`, `"{label}"`, `"✕"`
        if let TokenKind::Str(s) = &body[i].kind {
            if string_has_accessible_text(s) {
                return true;
            }
            i += 1;
            continue;
        }

        // 3. `if ... { ... } else { ... }` or `match ... { ... }` conditional children
        if matches!(
            &body[i].kind,
            TokenKind::Ident(kw) if kw == "if" || kw == "else" || kw == "match" || kw == "for"
        ) {
            // Find the next `{` and scan its contents recursively.
            let mut j = i + 1;
            while j < body.len() && !matches!(body[j].kind, TokenKind::LBrace) {
                j += 1;
            }
            if j < body.len()
                && let Some(close) = find_matching_brace(body, j)
            {
                if element_has_accessible_child_text(&body[j + 1..close]) {
                    return true;
                }
                i = close + 1;
                continue;
            }
            i += 1;
            continue;
        }

        // 4. Child RSX element: `span { ... }`, `div { ... }`, `svg { ... }`, etc.
        if let TokenKind::Ident(_) = &body[i].kind
            && i + 1 < body.len()
            && matches!(body[i + 1].kind, TokenKind::LBrace)
            && let Some(close) = find_matching_brace(body, i + 1)
        {
            let child_body = &body[i + 2..close];
            if !is_aria_hidden(child_body)
                && (has_direct_aria_name(child_body)
                    || element_has_accessible_child_text(child_body))
            {
                return true;
            }
            i = close + 1;
            continue;
        }

        // 5. Dynamic RSX child block `{ expr }` (e.g. `{btn_label}`, `{if x { "A" } else { "B" }}`)
        if matches!(body[i].kind, TokenKind::LBrace)
            && let Some(close) = find_matching_brace(body, i)
        {
            let block = &body[i + 1..close];
            // If the block contains `rsx!` or string literals or an expression,
            // check conservatively: a block with non-empty tokens that isn't
            // purely symbol literals counts as dynamic child text unless it's
            // only `rsx! { ... }` with symbol-only children.
            if block
                .iter()
                .any(|t| matches!(&t.kind, TokenKind::Str(s) if string_has_accessible_text(s)))
            {
                return true;
            }
            // Bare expression like `{label}` or `{f.label()}` (no `rsx!`).
            let has_rsx = block
                .iter()
                .any(|t| matches!(&t.kind, TokenKind::Ident(id) if id == "rsx"));
            if !has_rsx && block.iter().any(|t| matches!(&t.kind, TokenKind::Ident(_))) {
                return true;
            }
            i = close + 1;
            continue;
        }

        i += 1;
    }
    false
}

/// Strip `#[cfg(test)]` items (modules/functions) from a token stream so only
/// production UI code is audited.
fn strip_cfg_test_items(tokens: &[Token]) -> Vec<Token> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        // Match `# [ cfg ( test ) ]`
        let is_cfg_test = matches!(tokens[i].kind, TokenKind::Other('#'))
            && i + 6 < tokens.len()
            && matches!(tokens[i + 1].kind, TokenKind::Other('['))
            && matches!(&tokens[i + 2].kind, TokenKind::Ident(s) if s == "cfg")
            && matches!(tokens[i + 3].kind, TokenKind::LParen)
            && matches!(&tokens[i + 4].kind, TokenKind::Ident(s) if s == "test")
            && matches!(tokens[i + 5].kind, TokenKind::RParen)
            && matches!(tokens[i + 6].kind, TokenKind::Other(']'));
        if is_cfg_test {
            // Skip through the annotated item's balanced `{ ... }` or `;`.
            let mut j = i + 7;
            while j < tokens.len() {
                if matches!(tokens[j].kind, TokenKind::LBrace) {
                    if let Some(close) = find_matching_brace(tokens, j) {
                        j = close + 1;
                    } else {
                        j = tokens.len();
                    }
                    break;
                }
                if matches!(tokens[j].kind, TokenKind::Other(';')) {
                    j += 1;
                    break;
                }
                j += 1;
            }
            i = j;
            continue;
        }
        out.push(tokens[i].clone());
        i += 1;
    }
    out
}

/// Audit a single Rust source string and return `(button_count, violations)`.
fn audit_source(file: &str, src: &str) -> (usize, Vec<ButtonViolation>) {
    let tokens = strip_cfg_test_items(&lex(src));
    let mut button_count = 0usize;
    let mut violations = Vec::new();
    let mut i = 0;

    while i < tokens.len() {
        let is_button_el = matches!(&tokens[i].kind, TokenKind::Ident(s) if s == "button")
            && i + 1 < tokens.len()
            && matches!(tokens[i + 1].kind, TokenKind::LBrace)
            // Exclude struct-like `::button {` or `.button` or `fn button`
            && !matches!(
                i.checked_sub(1).and_then(|p| tokens.get(p)).map(|t| &t.kind),
                Some(TokenKind::Colon | TokenKind::Other('.'))
            );
        if is_button_el && let Some(close) = find_matching_brace(&tokens, i + 1) {
            button_count += 1;
            let body = &tokens[i + 2..close];
            if !has_direct_aria_name(body) && !element_has_accessible_child_text(body) {
                violations.push(ButtonViolation {
                    file: file.to_string(),
                    line: tokens[i].line,
                    reason: "button has no aria-label/aria-labelledby and no accessible text content (icon-only, symbol-only, or empty)"
                        .to_string(),
                });
            }
        }
        i += 1;
    }

    (button_count, violations)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn scanner_catches_unlabelled_icon_symbol_and_empty_buttons() {
    let bad = r#"
        fn view() -> Element {
            rsx! {
                button { class: "icon-btn danger", title: "Remove contact", "✕" }
                button { class: "modal-x", onclick: close, "\u{2715}" }
                button { class: "fm-toggle", r#type: "button", role: "switch", "aria-checked": "{on}" }
                button { class: "icon-btn", span { "🗑" } }
                button { class: "icon-btn", "aria-label": "✕", "✕" }
            }
        }
    "#;
    let (count, violations) = audit_source("bad.rs", bad);
    assert_eq!(count, 5, "scanner must find all 5 buttons");
    assert_eq!(
        violations.len(),
        5,
        "every icon/symbol/empty button must fail: {violations:?}"
    );

    let good = r#"
        fn view() -> Element {
            rsx! {
                button { class: "icon-btn danger", title: "Remove contact", "aria-label": "Remove contact Alice", span { "aria-hidden": "true", "✕" } }
                button { class: "modal-x", "aria-label": "Close dialog", span { "aria-hidden": "true", "✕" } }
                button { class: "fm-toggle", r#type: "button", role: "switch", "aria-label": "{label}", "aria-checked": "{on}" }
                button { class: "btn", "Save" }
                button { class: "btn", if saved { "Saved" } else { "Save" } }
            }
        }
    "#;
    let (good_count, good_violations) = audit_source("good.rs", good);
    assert_eq!(good_count, 5);
    assert!(
        good_violations.is_empty(),
        "labelled and text buttons must pass: {good_violations:?}"
    );
}

#[test]
fn every_ui_button_has_an_accessible_name_388() {
    let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_root, &mut files);
    assert!(!files.is_empty(), "expected Rust files under {src_root:?}");

    let mut total_buttons = 0usize;
    let mut all_violations = Vec::new();
    for path in files {
        if path.file_name().is_some_and(|n| n == "a11y_audit.rs") {
            continue;
        }
        let rel = path
            .strip_prefix(env!("CARGO_MANIFEST_DIR"))
            .unwrap_or(&path)
            .display()
            .to_string();
        let src = fs::read_to_string(&path).expect("read ui source file");
        let (count, violations) = audit_source(&rel, &src);
        total_buttons += count;
        all_violations.extend(violations);
    }

    assert!(
        total_buttons >= 50,
        "audit scanned only {total_buttons} buttons; scanner may have drifted"
    );
    assert!(
        all_violations.is_empty(),
        "Found {} button(s) without an accessible name (freenet/mail#388):\n{}",
        all_violations.len(),
        all_violations
            .iter()
            .map(|v| format!("  {}:{}: {}", v.file, v.line, v.reason))
            .collect::<Vec<_>>()
            .join("\n")
    );
}
