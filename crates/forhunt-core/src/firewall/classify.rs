//! From a parsed line to an event id: what happened, whatever the vendor.

use std::sync::LazyLock;

use forhunt_netlog::{F, Product, Record};
use regex::{Regex, RegexBuilder};

use super::*;

fn re(p: &str) -> Regex {
    RegexBuilder::new(p)
        .case_insensitive(true)
        .build()
        .expect("constant pattern")
}

macro_rules! patterns {
    ($($(#[$m:meta])* $n:ident = $p:expr;)*) => {
        $($(#[$m])* static $n: LazyLock<Regex> = LazyLock::new(|| re($p));)*
    };
}

patterns! {
    /// The device's own administrators, not its users. The numbers are Cisco
    /// ASA messages (SSH, telnet, ASDM logins).
    ADMIN = r"^administrator\b|\b(zone|device|system|local|firewall) administrator\b|administrator (\S+ )?(login|log(ged)? ?(in|on|out|off)|authenticat|session)|\blogged (in|out) (via|from) (web|cli|console|ssh|telnet|api|panorama)\b|admin(istrative)? login|management user|web ?ui|webconfigurator|\bwsm user|event/system|event/(gui|cli)|smartconsole|expert shell|web_api|console login|\b10903[34]\b|\b60500[45]\b|\b61110[1-3]\b";
    /// `user administrator`, `for administrator`: a name, not a role.
    NAMED = r#"\b(user|username|uname|for|account)\b\s*[=:]?\s*['"<]?administrator\b"#;
    CLOSED = r"tunnel-down|disconnect|terminated|session_terminate|log(ged)?[ _-]?(out|off)|has been deleted|vpn session closed|tunnel closed|ssl-exit|lost connection|inactivity timer|\b602304\b";
    /// A session or a tunnel opened, not a step on the way.
    OPENED = r"tunnel-up|(tunnel|phase|connection|session) (established|started|opened|up)\b|parent session started|sa up\b|logged in|login successful|\blogin success|\bsslvpn login\b|vpn_connect\b|has been created|session created|phase 2 completed|negotiation complete|kmd_pm_sa_established|gateway-connected|gateway-(setup|switch)|peer connection initiated|' (- )?connected$|\b602303\b";
    AUTHENTICATED = r"authenticat|gateway-auth|gw-auth|portal-auth|auth_success|login";
    LOGIN = r"log(ged)?[ -]?(in|on)\b|\blogin\b";
    /// Commands that change nothing, and the bookkeeping around sessions.
    READ_ONLY = r#"(executed (the|cmd:?)|command|cmd_data=)\s*["']?(show|ping|login|logout|exit|enable|disable|terminal|cd|ls|list|display|help|quit|traceroute)\b|\b111009\b|ui_(child|logout|junoscript)|\b(quit|system ident)$"#;
}

/// `text` without the word `name`, whatever its case.
fn without<'a>(text: &'a str, name: &str) -> Cow<'a, str> {
    if !name.eq_ignore_ascii_case("administrator") && !ADMIN.is_match(name) {
        return Cow::Borrowed(text);
    }
    Cow::Owned(text.replace(name, ""))
}

pub(super) fn event_id(r: &Record) -> u32 {
    let ok = matches!(r.get(F::Outcome), "allowed" | "success");
    let bad = matches!(r.get(F::Outcome), "blocked" | "failure");
    let category = match r.get(F::Category) {
        // NetScaler files the commands of its administrators under system.
        "system" if r.get(F::MsgId) == "CMD_EXECUTED" => "admin",
        c => c,
    };
    match category {
        "traffic" if ok => return EID_ALLOWED,
        "traffic" if bad => return EID_DENIED,
        "traffic" => return EID_TRAFFIC,
        "threat" => return EID_THREAT,
        "web" | "dns" => return EID_WEB,
        "vpn" | "auth" | "admin" => {}
        _ => return EID_SYSTEM,
    }
    let text = [F::LogType, F::MsgId, F::Action, F::Message]
        .map(|f| r.get(f))
        .join(" ");
    let closed = CLOSED.is_match(&text);
    // The user's name says nothing of the device's administration.
    let kind = [F::LogType, F::MsgId, F::Action]
        .map(|f| r.get(f))
        .join(" ");
    let unnamed = without(r.get(F::Message), r.get(F::User));
    let unnamed = NAMED.replace_all(&unnamed, "");
    let admin = ADMIN.is_match(&kind)
        || ADMIN.is_match(unnamed.trim_start())
        || (r.product == Product::JuniperSrx && category == "auth");
    match category {
        "admin" if LOGIN.is_match(&text) && !READ_ONLY.is_match(&text) && !closed => {
            if bad {
                EID_ADMIN_FAILED
            } else if ok {
                EID_ADMIN_OK
            } else {
                EID_ADMIN
            }
        }
        "admin" if READ_ONLY.is_match(&text) => EID_ADMIN,
        "admin" => EID_CONFIG,
        _ if admin && closed => EID_ADMIN,
        _ if admin && bad => EID_ADMIN_FAILED,
        _ if admin && (ok || LOGIN.is_match(&text)) => EID_ADMIN_OK,
        // Traffic refused inside a session.
        "vpn" if bad && r.get(F::Outcome) == "blocked" && !r.get(F::DstIp).is_empty() => EID_DENIED,
        "vpn" if bad => EID_VPN_FAILED,
        "vpn" if closed => EID_VPN_DOWN,
        "vpn" if OPENED.is_match(&text) => EID_VPN_UP,
        "vpn" if ok && r.product == Product::NetScaler && r.get(F::MsgId) == "LOGIN" => EID_VPN_UP,
        "vpn" if ok && AUTHENTICATED.is_match(&text) => EID_AUTH_OK,
        "vpn" => EID_VPN,
        _ if closed => EID_AUTH,
        _ if bad => EID_AUTH_FAILED,
        _ if ok => EID_AUTH_OK,
        _ => EID_AUTH,
    }
}
