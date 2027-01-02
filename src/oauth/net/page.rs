//! HTML waiting and refusal pages for browser OAuth consent flows.

use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Response};

use super::super::{Ask, family_words, redirect_origin, scope_families, scope_oidc};
use super::cors;

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn address_of(issuer: &str) -> String {
    issuer
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .to_string()
}

/// Human-readable description of what `scope` opens.
pub fn scope_words(scope: Option<&str>) -> String {
    let words: Vec<&str> = scope_families(scope)
        .into_iter()
        .chain(scope_oidc(scope))
        .map(family_words)
        .filter(|text| !text.is_empty())
        .collect();
    match words.as_slice() {
        [] => "nothing at your address itself".to_string(),
        [one] => (*one).to_string(),
        [first @ .., last] => format!("{}, and {last}", first.join(", ")),
    }
}

pub(super) fn waiting_page(issuer: &str, ask: &Ask) -> Response {
    let address = escape(&address_of(issuer));
    let client = escape(&ask.client_name);
    let origin = escape(&redirect_origin(&ask.redirect_uri));
    let asks_for = escape(&scope_words(ask.scope.as_deref()));
    let lede = format!(
        "<strong>{client}</strong> wants to connect to <strong>{address}</strong> and be \
         sent back to <strong>{origin}</strong>. It asks to {asks_for}, for thirty days. \
         Let it in from Proxy on your Mac or phone, or reject it there."
    );
    let html = page(
        issuer,
        "Let it in?",
        &lede,
        Some((ask.client_name.as_str(), ask.id.as_str())),
    );
    cors(
        (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Html(html),
        )
            .into_response(),
    )
}

const WAITING_SCRIPT: &str = r#"<script>
(function () {
  var note = document.getElementById("note");
  var client = note.dataset.client;
  var ask = new URL("ask/" + note.dataset.ask, location.href);
  var tick = function () {
    fetch(ask, { cache: "no-store" }).then(function (r) { return r.json(); }).then(function (answer) {
      if (answer.status === "let_in") {
        note.textContent = "Let in. Taking you back to " + client + "\u2026";
        location.replace(answer.redirect);
      } else if (answer.status === "refused") {
        note.textContent = "Not let in. Nothing changed. Taking you back\u2026";
        location.replace(answer.redirect);
      } else if (answer.status === "redeemed") {
        note.textContent = "Already connected to " + client + ".";
      } else if (answer.status === "gone") {
        note.textContent = "This ask is no longer open. Start again from " + client + ".";
      } else {
        setTimeout(tick, 2000);
      }
    }).catch(function () { setTimeout(tick, 4000); });
  };
  tick();
})();
</script>"#;

pub(super) fn page(
    issuer: &str,
    title: &str,
    lede_html: &str,
    waiting: Option<(&str, &str)>,
) -> String {
    let address = escape(&address_of(issuer));
    let title = escape(title);
    let (note, script) = match waiting {
        Some((client_name, ask_id)) => (
            format!(
                r#"<p id="note" class="note" data-client="{}" data-ask="{}">Waiting for you&hellip;</p>"#,
                escape(client_name),
                escape(ask_id)
            ),
            WAITING_SCRIPT,
        ),
        None => (
            r#"<p id="note" class="note">Go back to where you started and try again.</p>"#
                .to_string(),
            "",
        ),
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · {address}</title>
<style>
  :root {{ color-scheme: light dark; --ink: #18181b; --muted: #71717a; --paper: #fafafa; --line: #e4e4e7; }}
  @media (prefers-color-scheme: dark) {{ :root {{ --ink: #fafafa; --muted: #a1a1aa; --paper: #09090b; --line: #27272a; }} }}
  body {{ margin: 0; background: var(--paper); color: var(--ink); font: 17px/1.5 -apple-system, BlinkMacSystemFont, "Inter", system-ui, sans-serif; }}
  main {{ max-width: 34rem; margin: 18vh auto 0; padding: 0 16px; }}
  h1 {{ font-size: 1.5rem; margin: 0 0 .75rem; }}
  p {{ margin: 0 0 1rem; }}
  .note {{ color: var(--muted); border-top: 1px solid var(--line); padding-top: 1rem; }}
  .address {{ color: var(--muted); font-size: .9rem; }}
</style>
</head>
<body>
<main>
  <p class="address">{address}</p>
  <h1>{title}</h1>
  <p>{lede}</p>
  {note}
</main>
{script}
</body>
</html>
"#,
        lede = lede_html,
    )
}
