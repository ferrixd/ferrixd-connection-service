//! The web pages. Everything that somebody else wrote goes through
//! [`escape`].

use std::fmt::Write as _;

use crate::config::Config;
use crate::stats::{Groups, SMALLEST, Stats};
use crate::store::Entry;

/// Text that is safe in HTML and in quoted attributes.
#[must_use]
pub fn escape(text: &str) -> String {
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

fn page(config: &Config, title: &str, content: &str) -> String {
    let base = escape(config.base_path());
    let operator = escape(&config.operator);
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title} · ferrixd directory</title>\n<link rel=\"stylesheet\" href=\"{base}/style.css\">\n</head>\n<body>\n\
         <header><strong>ferrixd directory</strong> <nav><a href=\"{base}/\">Servers</a> · \
         <a href=\"{base}/stats\">Statistics</a> · <a href=\"{base}/privacy\">Privacy</a></nav></header>\n\
         <main>\n<h1>{title}</h1>\n{content}</main>\n\
         <footer>Run by {operator}. Reports of abuse: {contact}</footer>\n</body>\n</html>\n",
        contact = escape(&config.contact),
    )
}

fn review(config: &Config) -> &'static str {
    if config.review {
        "A person looks at each entry before it is shown, and again when it changes."
    } else {
        "Entries are shown without a review."
    }
}

/// The public list.
#[must_use]
pub fn list(config: &Config, entries: &[Entry]) -> String {
    let mut out = format!(
        "<p>IRC servers that run <a href=\"https://ferrixd.github.io/ferrixd/\">ferrixd</a> and whose operators \
         want to be found. Each address proved within the last day that it belongs to the server listed. {} \
         The descriptions are the operators' own.</p>\n",
        review(config)
    );
    if entries.is_empty() {
        out.push_str("<p>No server is listed yet.</p>\n");
        return page(config, "Servers", &out);
    }
    out.push_str("<ul class=\"servers\">\n");
    for Entry {
        listing, trusted, ..
    } in entries
    {
        // `bdi` keeps text in other directions from changing its surroundings.
        let _ = writeln!(out, "<li><h2><bdi>{}</bdi></h2>", escape(&listing.name));
        if !listing.description.is_empty() {
            let _ = writeln!(out, "<p><bdi>{}</bdi></p>", escape(&listing.description));
        }
        let security = match (listing.tls, trusted) {
            (false, _) => "without encryption",
            (true, Some(false)) => "TLS, but clients will not trust the certificate",
            (true, _) => "TLS",
        };
        let _ = writeln!(
            out,
            "<p><code>{}</code> <span class=\"soft\">({security})</span></p>",
            escape(&listing.address)
        );
        if let Some(website) = &listing.website {
            let url = escape(website);
            let _ = writeln!(
                out,
                "<p><a href=\"{url}\" rel=\"nofollow noopener noreferrer ugc\">{url}</a></p>"
            );
        }
        if let Some(contact) = listing.contact.as_deref().filter(|c| !c.trim().is_empty()) {
            let _ = writeln!(out, "<p>Contact: <bdi>{}</bdi></p>", escape(contact));
        }
        if !listing.tags.is_empty() {
            let tags: String = listing
                .tags
                .iter()
                .map(|t| format!("<span class=\"tag\">{}</span>", escape(t)))
                .collect();
            let _ = writeln!(out, "<p>{tags}</p>");
        }
        out.push_str("</li>\n");
    }
    out.push_str("</ul>\n");
    page(config, "Servers", &out)
}

/// The statistics.
#[must_use]
pub fn stats(config: &Config, stats: &Stats) -> String {
    let mut out = format!(
        "<p>From servers whose operators switched the anonymous heartbeat on. Counted are those heard from in the \
         last 8 days. Groups of fewer than {SMALLEST} are not shown. Nobody checks these figures: anyone can send \
         invented reports, so they are no exact count of installations.</p>\n"
    );
    if stats.instances == 0 {
        let _ = writeln!(
            out,
            "<p>There are fewer than {SMALLEST} servers, too few to say more.</p>"
        );
        return page(config, "Statistics", &out);
    }
    let _ = writeln!(
        out,
        "<p><strong>{}</strong> active servers</p>",
        stats.instances
    );
    let tables: [(&str, &Groups); 7] = [
        ("Version", &stats.versions),
        ("Plugin ABI", &stats.plugin_abis),
        ("System", &stats.systems),
        ("Uptime", &stats.uptimes),
        ("Users", &stats.users),
        ("Channels", &stats.channels),
        ("Features in use", &stats.features),
    ];
    for (title, groups) in tables.into_iter().filter(|(_, groups)| !groups.is_empty()) {
        let _ = write!(out, "<h2>{title}</h2>\n<table>\n");
        for (name, count) in groups {
            let _ = writeln!(
                out,
                "<tr><th scope=\"row\">{}</th><td class=\"number\">{count}</td></tr>",
                escape(name)
            );
        }
        out.push_str("</table>\n");
    }
    page(config, "Statistics", &out)
}

/// The privacy notice: what this program does, with who runs it.
#[must_use]
pub fn privacy(config: &Config) -> String {
    let note: String = config
        .privacy_note
        .split("\n\n")
        .filter(|p| !p.trim().is_empty())
        .map(|p| format!("<p>{}</p>\n", escape(p.trim())))
        .collect();
    let content = format!(
        "<p>This service is run by {operator}. Contact: {contact}</p>\n{note}\
<h2>Visitors of these pages</h2>
<p>There are no cookies, no scripts and nothing from other servers, and this program writes no log of visits. \
The web server in front of it may keep one.</p>
<h2>Listed servers</h2>
<p>Operators who switch the listing on send a name, a description, an address, and if they want a website, a \
contact and tags. All of that is published here and as <a href=\"{base}/v1/listings\">JSON</a>, for anyone to use. {review}</p>
<p>Also stored are the public key that signs the reports, the time of the last report, and the results of checking \
the address. To check it, this service connects to it about twice a day.</p>
<p>A listing is deleted at once with <code>ferrixd ctl reporting delist</code>, and by itself 8 days after the last \
report. Copies that others made are beyond our reach.</p>
<h2>Heartbeats</h2>
<p>Servers whose operators switch the heartbeat on send their version, plugin ABI and operating system, ranges for \
uptime, users and channels, and which of a few features are on. That is stored under a random ID, together with the \
times of the first and the last report. It is not connected with a listing. It is used for the \
<a href=\"{base}/stats\">statistics</a>, which show no group of fewer than {SMALLEST}.</p>
<p>An ID is deleted 90 days after its last report. <code>ferrixd ctl reporting reset-id heartbeat</code> on the server \
starts a new one.</p>
<h2>IP addresses</h2>
<p>The address a report comes from is used to limit how many are accepted. It is kept in memory for a day at most, and \
neither stored nor logged.</p>
<h2>Your rights</h2>
<p>To know, correct or delete what is stored about your server, write to the contact above. For a heartbeat, add the ID \
that <code>ferrixd ctl reporting preview</code> shows: without it, nobody can tell which one is yours.</p>\n",
        operator = escape(&config.operator),
        contact = escape(&config.contact),
        base = escape(config.base_path()),
        review = review(config),
    );
    page(config, "Privacy", &content)
}
