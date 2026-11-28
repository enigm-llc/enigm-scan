//! Mutation fuzzing of every parser that reads data from the phone: valid
//! samples are corrupted thousands of ways (bit flips, truncation, repeated
//! and spliced bytes, hostile numbers) and each parser must neither panic nor
//! run away. No dependencies and no nightly toolchain: a deterministic
//! generator, so a failure is reproduced by its seed.
//!
//!   ENIGM_FUZZ_ITERATIONS=200000 cargo test --release --test fuzz
//!
//! CI runs a short pass (the default) on every change.
use enigm_scan_core::{
    android, apk, behavior, extractions, ios_diagnostics, model::Report, network,
};
use std::{
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

fn iterations() -> usize {
    std::env::var("ENIGM_FUZZ_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(600)
}
/// xorshift64*: deterministic, so every input can be regenerated.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}
const HOSTILE: &[&[u8]] = &[
    b"\x00",
    b"\xff\xff\xff\xff",
    b"4294967295",
    b"-1",
    b"999999999999999999999",
    b"\n",
    b"\r\n",
    b"[",
    b"]",
    b"(",
    b")",
    b":",
    b"=",
    b"/",
    b"..",
    b"\"",
    b"\\",
    b"Package [",
    b"  Uid ",
    b"Access: [",
    b"remaining client pid:",
    b"SIGTERM: [",
    b"package:",
    b" installer=",
    b"uid:",
    b"\xef\xbf\xbd",
    b"\xc3\x28",
];
/// One corrupted variant of `seed`.
fn mutate(rng: &mut Rng, seed: &[u8], seeds: &[&[u8]]) -> Vec<u8> {
    let mut out = seed.to_vec();
    for _ in 0..=rng.below(4) {
        let at = rng.below(out.len() + 1);
        match rng.below(7) {
            0 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] ^= 1 << rng.below(8);
            }
            1 => out.truncate(at),
            2 => {
                let piece = HOSTILE[rng.below(HOSTILE.len())];
                out.splice(at..at, piece.iter().copied());
            }
            3 if at < out.len() => {
                let end = (at + rng.below(64)).min(out.len());
                let copy: Vec<u8> = out[at..end].to_vec();
                for _ in 0..rng.below(50) {
                    out.splice(at..at, copy.iter().copied());
                }
            }
            4 => {
                let other = seeds[rng.below(seeds.len())];
                let from = rng.below(other.len() + 1);
                out.splice(at..at, other[from..].iter().copied().take(256));
            }
            5 if !out.is_empty() => {
                let end = (at + rng.below(32)).min(out.len());
                out.drain(at..end);
            }
            _ => out.insert(at, rng.next() as u8),
        }
    }
    out.truncate(1 << 20);
    out
}
/// Runs `parse` on many variants of the seeds; each call must return within
/// a second.
fn fuzz(name: &str, seeds: &[&[u8]], parse: impl Fn(&[u8])) {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ name.len() as u64);
    for seed in seeds {
        parse(seed);
    }
    for i in 0..iterations() {
        let input = mutate(&mut rng, seeds[i % seeds.len()], seeds);
        let started = Instant::now();
        parse(&input);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{name}: iteration {i} took {:?}",
            started.elapsed()
        );
    }
}
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn ios_parsers_survive_hostile_input() {
    let shutdown: &[&[u8]] = &[
        b"remaining client pid: 1023 (/usr/libexec/backboardd)\nremaining client pid: 0 (/kernel/C3774576-A524-30FC-A09E-5E55CB6475F1)\nAfter 1.12s, these clients are still here:\nSIGTERM: [1731150000]\n",
        b"remaining client pid: 812 (/private/var/db/com.apple.xpc.roleaccountd.staging/rolexd)\nSIGTERM: [1732600000]\n",
    ];
    fuzz("shutdown", shutdown, |b| {
        let _ = ios_diagnostics::parse_shutdown_log(&text(b));
    });
    let crashes: &[&[u8]] = &[
        b"{\"app_name\":\"bh\",\"timestamp\":\"2026-11-20 10:10:10.00 +0100\",\"bug_type\":\"309\",\"name\":\"bh\"}\n{\"procName\":\"bh\",\"procPath\":\"/private/var/tmp/bh\",\"exception\":{\"type\":\"EXC_BAD_ACCESS\"}}",
        b"Incident Identifier: X\nProcess:         bh [123]\nPath:            /private/var/tmp/bh\nDate/Time: 2026-11-20 10:10:10.00 +0100\n",
    ];
    fuzz("crash", crashes, |b| {
        let _ = ios_diagnostics::parse_crash_report(&text(b));
    });
    let ps: &[&[u8]] = &[
        b"USER PID COMMAND\nroot 1 /sbin/launchd\nmobile 812 /private/var/db/x/rolexd -arg /../y\n",
    ];
    fuzz("ps", ps, |b| {
        let _ = ios_diagnostics::parse_process_list(&text(b));
        for line in text(b).lines() {
            let _ = ios_diagnostics::location(ios_diagnostics::executable_of(line));
        }
    });
}

#[test]
fn android_parsers_survive_hostile_input() {
    let packages: &[&[u8]] = &[
        b"package:/data/app/~~a1b==/com.whatsapp-x9==/base.apk=com.whatsapp  installer=com.android.vending uid:10123\npackage:/system/app/S/S.apk=com.android.settings  installer=null uid:1000\n",
    ];
    fuzz("packages", packages, |b| {
        let mut p = android::parse_packages(&text(b));
        android::mark_system(&mut p, &text(b));
        android::apply_hashes(&mut p, &text(b));
    });
    let net: &[&[u8]] = &[b"  sl  local_address rem_address   st\n   0: 0100007F:1F90 08080808:01BB 01 0\n   1: 00000000000000000000000000000000:0000 0000000000000000FFFF000001010101:01BB 01\n"];
    fuzz("proc_net", net, |b| {
        let _ = android::parse_proc_net(&text(b));
    });
    let netstats: &[&[u8]] = &[b"UID stats:\n  ident=[{type=MOBILE}] uid=10123 set=BACKGROUND tag=0x0\n    NetworkStatsHistory: bucketDuration=3600\n      st=1700000000 rb=100 rp=1 tb=6000000 tp=10 op=0\n"];
    fuzz("netstats", netstats, |b| {
        let _ = android::parse_background_upload(&text(b));
    });
    let behaviour: &[&[u8]] = &[
        b"enabled_accessibility_services=com.x/.A:com.y/.B\nenabled_notification_listeners=com.x/.N\ndefault_input_method=com.x/.K\n",
        b"#op RECORD_AUDIO\nCurrent AppOps Service state:\n  Uid 10333:\n    state=cch\n    Package com.evil.spy:\n      RECORD_AUDIO (allow):\n        null=[\n          Access: [fgsvc-s] 2026-11-24 21:00:00.000 (-2h3m4s5ms) duration=+20m\n        ]\n",
        b"  Package [com.evil.spy] (5f1c2a3):\n    firstInstallTime=2026-11-20 09:13:44\n      android.permission.RECORD_AUDIO: granted=true, flags=[ USER_SET ]\n",
        b"3 activities found:\n  Activity #0:\n    com.whatsapp/.Main\n",
        b"Device Policy Management\n  Enabled Device Admins (User 0, provisioningState: 0):\n    com.x/.Admin:\n",
        b"[ro.build.tags]: [release-keys]\n[ro.boot.verifiedbootstate]: [orange]\n#su\n/system/xbin/su\n",
    ];
    fuzz("behaviour", behaviour, |b| {
        let t = text(b);
        let settings = behavior::parse_settings(&t);
        for value in settings.values() {
            let _ = behavior::parse_components(value);
        }
        let _ = behavior::parse_app_ops(&t);
        let _ = behavior::parse_package_grants(&t);
        let _ = behavior::parse_launchable(&t);
        let _ = behavior::parse_device_admins(&t);
        let _ = behavior::parse_properties(&t);
        let _ = behavior::parse_su_paths(&t);
    });
}

#[test]
fn network_capture_survives_hostile_input() {
    // A minimal pcap: global header and one Ethernet/IPv4/UDP DNS query.
    let mut pcap = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
    ];
    let packet: Vec<u8> = [
        &[0u8; 12][..],
        &[0x08, 0x00],
        &[
            0x45, 0, 0, 57, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 8, 8, 8, 8,
        ],
        &[0xc3, 0x50, 0, 53, 0, 37, 0, 0],
        &[0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0],
        b"\x07example\x03com\x00\x00\x01\x00\x01",
    ]
    .concat();
    let len = packet.len() as u32;
    pcap.extend_from_slice(&[0; 8]);
    pcap.extend_from_slice(&len.to_le_bytes());
    pcap.extend_from_slice(&len.to_le_bytes());
    pcap.extend_from_slice(&packet);
    let (bytes, key) = signed_fixture();
    let rules = enigm_scan_core::rules::VerifiedRules::verify(&bytes, &key, 1000, 1).unwrap();
    let cancel = AtomicBool::new(false);
    fuzz("pcap", &[&pcap], |b| {
        let mut report = Report::new("ios", 1);
        let _ = network::analyze_usb_capture(b, &rules, &mut report, &cancel);
    });
}

#[test]
fn apk_reader_and_mvt_results_survive_hostile_files() {
    let dir = tempfile::tempdir().unwrap();
    // The certificate reader takes a path: write each variant to a file.
    let apk_seeds: &[&[u8]] = &[
        b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x03\x00\x00\x00\x11\x00\x00\x00META-INF/CERT.RSA0\x03\x02\x01\x01PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x03\x00\x00\x00\x11\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00META-INF/CERT.RSAPK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00\x3f\x00\x00\x00\x32\x00\x00\x00\x00\x00",
    ];
    let path = dir.path().join("x.apk");
    fuzz("apk", apk_seeds, |b| {
        std::fs::write(&path, b).unwrap();
        let _ = apk::signing_certificates(&path);
    });
    let mvt = dir.path().join("mvt");
    std::fs::create_dir(&mvt).unwrap();
    let results: &[&[u8]] = &[
        br#"[{"url":"https://apple-id-verify.com/a","timestamp":"2026-11-01T10:00:00+00:00","source":"sms"}]"#,
        br#"[{"plist":{"PayloadDisplayName":"x","PayloadContent":[{"PayloadType":"com.apple.security.root"}]},"install_date":"2026-11-20T08:00:00Z"}]"#,
        br#"[{"relative_path":"Library/Caches/.com.apple.notes.cache.plist","domain":"HomeDomain"}]"#,
    ];
    let (bytes, key) = signed_fixture();
    let rules = enigm_scan_core::rules::VerifiedRules::verify(&bytes, &key, 1000, 1).unwrap();
    fuzz("mvt results", results, |b| {
        for name in [
            "urls.json",
            "safari_history.json",
            "configuration_profiles.json",
            "manifest.json",
        ] {
            std::fs::write(mvt.join(name), b).unwrap();
        }
        let mut report = Report::new("ios", 1);
        extractions::analyze(&mvt, &mut report);
        extractions::file_names(&mvt, &rules, &mut report);
    });
}

/// A signed bundle with one rule, for parsers that need verified rules.
fn signed_fixture() -> (Vec<u8>, [u8; 32]) {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[7; 32]);
    let payload = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 3, "version": 1, "issuedAt": 999, "expiresAt": 1099,
        "rules": [{"id": "t.domain", "kind": "domain", "value": "example.com",
                   "source": "https://example.invalid/r", "published": "synthetic test only"}]
    }))
    .unwrap();
    let signature = key.sign(&payload);
    (
        serde_json::to_vec(&serde_json::json!({
            "payload": STANDARD.encode(&payload),
            "signature": STANDARD.encode(signature.to_bytes()),
        }))
        .unwrap(),
        key.verifying_key().to_bytes(),
    )
}
