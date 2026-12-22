//! Firewall and VPN logs of the same attack scenario, as several vendors
//! write them. Every line is written for this project: hosts are fictional,
//! outside addresses come from the documentation ranges (RFC 5737).

/// `HH:MM:SS` on 2024-03-11, `s` seconds after 08:00:00 UTC, shifted by
/// `zone` hours.
fn hms(s: u32, zone: u32) -> String {
    let t = 8 * 3600 + zone * 3600 + s;
    format!("{:02}:{:02}:{:02}", t / 3600, t / 60 % 60, t % 60)
}

/// A FortiGate line (`key=value`, local time with its offset).
fn fgt(s: u32, id: &str, kind: &str, level: &str, rest: &str) -> String {
    let (ty, sub) = kind.split_once('/').unwrap_or((kind, ""));
    let epoch = 1_710_144_000u64 + s as u64;
    format!(
        "date=2024-03-11 time={} devname=\"FW-HQ\" devid=\"FGT60F0000000001\" \
         eventtime={epoch}000000000 tz=\"+0100\" logid=\"{id}\" type=\"{ty}\" subtype=\"{sub}\" \
         level=\"{level}\" vd=\"root\" {rest}\n",
        hms(s, 1)
    )
}

struct Conn<'a> {
    src: &'a str,
    dst: &'a str,
    dport: u16,
    proto: u8,
    action: &'a str,
    app: &'a str,
    sent: u64,
}

fn traffic(s: u32, c: &Conn<'_>) -> String {
    let Conn {
        src,
        dst,
        dport,
        proto,
        action,
        app,
        sent,
    } = c;
    let policy = if *action == "deny" { 0 } else { 12 };
    fgt(
        s,
        "0000000013",
        "traffic/forward",
        "notice",
        &format!(
            "srcip={src} srcport={} srcintf=\"port2\" srcintfrole=\"lan\" dstip={dst} dstport={dport} \
             dstintf=\"wan1\" dstintfrole=\"wan\" sessionid={} proto={proto} action=\"{action}\" \
             policyid={policy} policytype=\"policy\" service=\"{app}\" app=\"{app}\" duration=42 \
             sentbyte={sent} rcvdbyte=5120 sentpkt=12 rcvdpkt=10",
            49152 + s % 1000,
            100_000 + s
        ),
    )
}

/// The intrusion as the perimeter saw it: guessing, a VPN session, a new
/// administrator, a lateral move, an upload.
pub fn fortigate() -> String {
    let mut o = String::new();
    for (i, u) in ["admin", "test", "backup", "jsmith", "jdoe"]
        .iter()
        .enumerate()
    {
        o += &fgt(
            600 + i as u32 * 4,
            "0101039426",
            "event/vpn",
            "alert",
            &format!(
                "logdesc=\"SSL VPN login fail\" action=\"ssl-login-fail\" tunneltype=\"ssl-web\" \
                 tunnelid=0 remip=203.0.113.50 user=\"{u}\" group=\"N/A\" dst_host=\"N/A\" \
                 reason=\"sslvpn_login_permission_denied\" msg=\"SSL user failed to logged in\""
            ),
        );
    }
    o += &fgt(
        660,
        "0101039424",
        "event/vpn",
        "information",
        "logdesc=\"SSL VPN tunnel up\" action=\"tunnel-up\" tunneltype=\"ssl-tunnel\" tunnelid=77 \
         remip=203.0.113.50 tunnelip=10.212.134.200 user=\"jdoe\" group=\"VPN-Users\" \
         msg=\"SSL tunnel established\"",
    );
    let c = |src, dst, dport, action, app, sent| Conn {
        src,
        dst,
        dport,
        proto: 6,
        action,
        app,
        sent,
    };
    o += &traffic(
        720,
        &c("10.212.134.200", "10.0.0.17", 3389, "close", "RDP", 81_920),
    );
    o += &traffic(780, &c("10.0.0.17", "10.0.0.5", 445, "deny", "SMB", 0));
    o += &traffic(
        7_800,
        &c(
            "10.0.0.17",
            "203.0.113.50",
            443,
            "close",
            "HTTPS",
            734_003_200,
        ),
    );
    o += &fgt(
        8_000,
        "0101039425",
        "event/vpn",
        "information",
        "logdesc=\"SSL VPN tunnel down\" action=\"tunnel-down\" tunneltype=\"ssl-tunnel\" tunnelid=77 \
         remip=203.0.113.50 tunnelip=10.212.134.200 user=\"jdoe\" group=\"VPN-Users\" duration=7340 \
         sentbyte=1048576 rcvdbyte=2097152 msg=\"SSL tunnel shutdown\"",
    );
    o
}

/// One device that trips every check the scenario leaves quiet.
pub fn hunt() -> String {
    let admin = |s, id, desc: &str, rest: &str| {
        fgt(
            s,
            id,
            "event/system",
            "information",
            &format!("logdesc=\"{desc}\" user=\"admin\" ui=\"https(198.51.100.7)\" {rest}"),
        )
    };
    let mut o = String::new();
    o += &fgt(
        10,
        "0101039424",
        "event/vpn",
        "information",
        "logdesc=\"SSL VPN tunnel up\" action=\"tunnel-up\" tunneltype=\"ssl-tunnel\" tunnelid=5 \
         remip=198.51.100.7 user=\"svc-backup\" group=\"VPN-Users\" msg=\"SSL tunnel established\"",
    );
    o += &admin(
        20,
        "0100032002",
        "Admin login failed",
        "method=\"https\" srcip=198.51.100.7 dstip=192.0.2.1 action=\"login\" status=\"failed\" \
         reason=\"passwd_invalid\" msg=\"Administrator admin login failed from https(198.51.100.7)\"",
    );
    o += &admin(
        30,
        "0100032001",
        "Admin login successful",
        "method=\"https\" srcip=198.51.100.7 dstip=192.0.2.1 action=\"login\" status=\"success\" \
         reason=\"none\" msg=\"Administrator admin logged in successfully from https(198.51.100.7)\"",
    );
    for (s, path, obj, act) in [
        (40, "system.admin", "support1", "Add"),
        (50, "log.syslogd.setting", "status", "Edit"),
        (60, "firewall.policy", "44", "Add"),
    ] {
        o += &admin(
            s,
            "0100044547",
            "Object attribute configured",
            &format!(
                "action=\"{act}\" cfgtid=1 cfgpath=\"{path}\" cfgobj=\"{obj}\" cfgattr=\"x\" \
                 msg=\"{act} {path} {obj}\""
            ),
        );
    }
    o += &admin(
        70,
        "0100032095",
        "Admin performed an action from GUI",
        "action=\"download\" status=\"success\" msg=\"System config file has been downloaded by user \
         admin via GUI(198.51.100.7)\"",
    );
    o += &admin(
        80,
        "0100032138",
        "Device rebooted",
        "action=\"reboot\" msg=\"User admin rebooted the device from GUI(198.51.100.7)\"",
    );
    let ips = |s, src, dst, attack, action, url| {
        fgt(
            s,
            "0419016384",
            "utm/ips",
            "alert",
            &format!(
                "eventtype=\"signature\" severity=\"critical\" srcip={src} srcport=40000 \
                 srcintf=\"wan1\" dstip={dst} dstport=443 dstintf=\"root\" policyid=1 sessionid=9 \
                 action=\"{action}\" proto=6 service=\"HTTPS\" attack=\"{attack}\" hostname=\"192.0.2.1\" \
                 url=\"{url}\" msg=\"{attack}\""
            ),
        )
    };
    o += &ips(
        90,
        "198.51.100.7",
        "192.0.2.1",
        "Portal.Path.Traversal",
        "detected",
        "/remote/fgt_lang?lang=/../../../..//////////dev/cmdb/sslvpn_websession",
    );
    o += &ips(
        100,
        "10.0.0.31",
        "198.51.100.9",
        "Tor.Client.Botnet",
        "dropped",
        "/",
    );
    let web = |s, host: &str, url: &str, cat: &str, action: &str| {
        fgt(
            s,
            "0317013312",
            "utm/webfilter",
            "warning",
            &format!(
                "eventtype=\"ftgd_allow\" policyid=12 sessionid=10 user=\"jdoe\" srcip=10.0.0.31 \
                 srcport=50000 srcintf=\"port2\" dstip=198.51.100.20 dstport=80 dstintf=\"wan1\" \
                 proto=6 service=\"HTTP\" hostname=\"{host}\" action=\"{action}\" reqtype=\"direct\" \
                 url=\"{url}\" sentbyte=300 rcvdbyte=9000 direction=\"outgoing\" cat=26 \
                 catdesc=\"{cat}\" msg=\"URL belongs to a category\""
            ),
        )
    };
    o += &web(
        110,
        "198.51.100.20",
        "http://198.51.100.20/a/update.exe",
        "Malicious Websites",
        "passthrough",
    );
    o += &web(
        120,
        "gofile.io",
        "https://gofile.io/uploadFiles",
        "File Sharing and Storage",
        "passthrough",
    );
    let mut s = 200;
    for (src, dst, dport, proto, action, app) in [
        ("198.51.100.7", "10.0.0.40", 3389, 6, "close", "RDP"),
        ("10.0.0.31", "198.51.100.8", 4444, 6, "close", "tcp/4444"),
        ("10.0.0.31", "198.51.100.8", 445, 6, "close", "SMB"),
        ("10.0.0.31", "198.51.100.53", 53, 17, "accept", "DNS"),
        ("10.0.0.31", "198.51.100.21", 21, 6, "close", "FTP"),
        ("10.0.0.31", "198.51.100.8", 443, 6, "deny", "HTTPS"),
        ("10.0.0.31", "198.51.100.60", 443, 6, "close", "AnyDesk"),
        (
            "10.0.0.32",
            "198.51.100.70",
            3333,
            6,
            "close",
            "Stratum.Protocol",
        ),
        ("10.0.0.1", "198.51.100.80", 0, 47, "accept", "GRE"),
    ] {
        o += &traffic(
            s,
            &Conn {
                src,
                dst,
                dport,
                proto,
                action,
                app,
                sent: 4096,
            },
        );
        s += 10;
    }
    o
}

/// What a syslog server writes: two more vendors, a program that is not a
/// firewall, lines without a year or a zone.
pub fn syslog() -> String {
    let at = |s| format!("Mar 11 {}", hms(s, 0));
    [
        format!(
            "{} ASA-DR %ASA-4-113019: Group = VPN-Users, Username = jdoe, IP = 203.0.113.50, Session \
             disconnected. Session Type: SSL, Duration: 0h:12m:04s, Bytes xmt: 40960, Bytes rcv: 8192, \
             Reason: User Requested",
            at(100)
        ),
        format!(
            "{} ASA-DR %ASA-6-302013: Built outbound TCP connection 4242 for outside:203.0.113.50/443 \
             (203.0.113.50/443) to inside:10.1.0.8/51000 (192.0.2.9/51000)",
            at(110)
        ),
        format!(
            "{} ASA-DR %ASA-4-106023: Deny tcp src outside:203.0.113.50/40123 dst inside:10.1.0.8/3389 \
             by access-group \"outside_in\" [0x0, 0x0]",
            at(120)
        ),
        format!(
            "{} ASA-DR %ASA-6-113015: AAA user authentication Rejected : reason = Invalid password : \
             local database : user = jdoe : user IP = 203.0.113.50",
            at(130)
        ),
        format!("{} relay-01 cron[812]: (root) CMD (run-parts /etc/cron.hourly)", at(140)),
        format!(
            "{} gw-02 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.50 DST=192.0.2.10 LEN=60 TTL=51 \
             PROTO=TCP SPT=40124 DPT=22 SYN",
            at(150)
        ),
    ]
    .join("\n")
        + "\n"
}

/// A log no parser knows: a folder walk must leave it out.
pub const OTHER: &str =
    "2024-03-11 08:00:00 INFO service started\n2024-03-11 08:00:01 INFO ready\n";
