//! Full-fidelity JSON Lines: every System value and every payload field.

use forhunt_core::{EventView, Val};

use crate::{Writer, json};

pub fn write(w: &Writer<'_>, ev: &EventView<'_>, source: &str, out: &mut Vec<u8>) {
    out.extend_from_slice(b"{\"id\":\"");
    ev.id.write(out);
    out.extend_from_slice(b"\",\"timestamp\":\"");
    w.write_ts(ev.ts, out);
    out.extend_from_slice(b"\",\"computer\":");
    json::str(out, &ev.computer);
    out.extend_from_slice(b",\"channel\":");
    json::str(out, &ev.channel);
    out.extend_from_slice(b",\"provider\":");
    json::str(out, &ev.provider);
    out.extend_from_slice(b",\"event_id\":");
    json::u64(out, ev.event_id as u64);
    out.extend_from_slice(b",\"record_id\":");
    json::u64(out, ev.id.record);
    if ev.event_record_id != ev.id.record && ev.event_record_id != 0 {
        out.extend_from_slice(b",\"event_record_id\":");
        json::u64(out, ev.event_record_id);
    }
    out.extend_from_slice(b",\"level\":");
    json::u64(out, ev.level as u64);
    out.extend_from_slice(b",\"task\":");
    json::u64(out, ev.task as u64);
    out.extend_from_slice(b",\"opcode\":");
    json::u64(out, ev.opcode as u64);
    out.extend_from_slice(b",\"keywords\":");
    json::str(out, &ev.keywords);
    out.extend_from_slice(b",\"process_id\":");
    json::u64(out, ev.process_id as u64);
    out.extend_from_slice(b",\"thread_id\":");
    json::u64(out, ev.thread_id as u64);
    if !ev.user_sid.is_empty() {
        out.extend_from_slice(b",\"user_sid\":");
        json::str(out, &ev.user_sid);
    }
    if !ev.activity_id.is_empty() {
        out.extend_from_slice(b",\"activity_id\":");
        json::str(out, &ev.activity_id);
    }
    if !source.is_empty() {
        out.extend_from_slice(b",\"source_file\":");
        json::str(out, source);
    }
    out.extend_from_slice(b",\"data\":{");
    let mut seen = 0u64;
    for (i, f) in ev.fields.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        // JSON readers keep one value of a repeated key: `Name`, `Name[2]`.
        let bit = 1u64 << (name_hash(&f.name) & 63);
        let twins = if seen & bit != 0 {
            ev.fields[..i].iter().filter(|o| o.name == f.name).count()
        } else {
            0
        };
        seen |= bit;
        if twins > 0 {
            json::str(out, &format!("{}[{}]", f.name, twins + 1));
        } else {
            json::str(out, &f.name);
        }
        out.push(b':');
        value(out, &f.value);
    }
    out.extend_from_slice(b"}}\n");
}

/// Cheap hash that tells most of the names of one event apart.
fn name_hash(s: &str) -> u32 {
    let b = s.as_bytes();
    match b {
        [] => 0,
        [first, .., last] => {
            let mid = b[b.len() / 2] as u32;
            (b.len() as u32 + *first as u32 * 7 + mid * 13).wrapping_add(*last as u32 * 31)
        }
        [one] => *one as u32,
    }
}

pub(crate) fn value(out: &mut Vec<u8>, v: &Val<'_>) {
    match v {
        Val::Str(s) => json::str(out, s),
        Val::Num(n) => out.extend_from_slice(n.as_bytes()),
        Val::Bool(true) => out.extend_from_slice(b"true"),
        Val::Bool(false) => out.extend_from_slice(b"false"),
        Val::Null => out.extend_from_slice(b"null"),
    }
}

#[cfg(test)]
mod tests {
    use forhunt_core::EventView;
    use forhunt_core::event::Field;

    #[test]
    fn a_repeated_field_name_keeps_every_value() {
        let ev = EventView {
            fields: ["Path", "User", "Path", "Path"]
                .iter()
                .zip(["a", "b", "c", "d"])
                .map(|(n, v)| Field {
                    name: (*n).into(),
                    value: forhunt_core::event::Val::Str(v.into()),
                })
                .collect(),
            ..Default::default()
        };
        let map = forhunt_core::normalize::FieldMap::default_map();
        let w = crate::Writer::new(crate::Format::Jsonl, Default::default(), map);
        let mut out = Vec::new();
        w.write(&ev, "", &mut out);
        let s = String::from_utf8(out).unwrap();
        assert!(
            s.contains(r#""data":{"Path":"a","User":"b","Path[2]":"c","Path[3]":"d"}"#),
            "{s}"
        );
    }
}
