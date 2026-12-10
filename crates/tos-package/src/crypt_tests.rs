//! ADR 0015: gói mã hóa (mục "Kiểm tra"). Module con của `rw_tests` để dùng lại `Mem`, `Data`,
//! `package`, `bytes`, `write`. Mật khẩu thử sinh mới mỗi lần chạy (trừ đầu vào cố định của vector định dạng); Argon2 dùng tham số nhỏ nhất
//! (`KdfParams::TEST`) trừ test tham số mặc định.

use std::io::{self, Read};
use std::time::{Duration, Instant};

use tos_model::*;
use unicode_normalization::UnicodeNormalization;

use super::{Data, Files, Mem, bytes, package, write};
use crate::crypt::{
    self, ARGON2_RUNS, HEADER_LEN, aead_seal, fake_manifest, seal_chunk, seal_manifest,
};
use crate::write::write_core;
use crate::*;

/// Mật khẩu thử, sinh mới mỗi lần chạy test (không có mật khẩu cố định trong mã).
pub(super) fn pw_str() -> &'static str {
    use std::hash::{BuildHasher, Hasher};
    static PW: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PW.get_or_init(|| {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u128(
            std::time::SystemTime::UNIX_EPOCH
                .elapsed()
                .unwrap_or_default()
                .as_nanos(),
        );
        format!("thu-{:016x}", h.finish())
    })
}

/// Mật khẩu sai: khác `pw_str()`, cũng sinh lúc chạy.
pub(super) fn wrong_pw_str() -> String {
    format!("{}-sai", pw_str())
}

/// Chuỗi giả trong payload cài đặt: không được xuất hiện trong blob hay thông báo lỗi.
const SECRET: &str = "test-secret-payload";
const CHUNK: usize = 256;
const ID: &str = "goi-thu";

pub(super) fn pw() -> Password {
    Password::new(pw_str().into()).unwrap()
}

pub(super) fn unlock_pw(s: &str) -> Password {
    Password::for_unlock(s.into())
}

pub(super) fn key_for(id: &str) -> PackageKey {
    PackageKey::derive_for_test(&pw(), id)
}

pub(super) fn argon2_runs() -> usize {
    ARGON2_RUNS.with(|n| n.get())
}

fn no_secret(text: &str) {
    assert!(!text.contains(SECRET), "lộ nội dung manifest: {text}");
    assert!(!text.contains(pw_str()), "lộ mật khẩu: {text}");
}

/// Ba file (một file trải nhiều khối, một file có ADS) và một mục cài đặt có luồng, payload giả.
fn sample() -> (Manifest, Files) {
    let (mut m, mut data) = package(vec![
        (bytes(700, 1), vec![("Zone.Identifier", bytes(40, 2))]),
        (bytes(90, 3), vec![]),
        (bytes(10, 4), vec![]),
    ]);
    let id = ItemId(100);
    m.items.push(Item {
        id,
        group: "Phông chữ".into(),
        context: RunContext::Admin,
        owner: None,
        kind: ItemKind::Setting(SettingItem {
            kind: SettingKind::Font,
            name: "font 100".into(),
            payload: serde_json::json!({ "key": SECRET }),
            streams: vec![SettingStream {
                name: "file".into(),
                size: 300,
                source: LogicalPath::new(PathRoot::Drive('C'), r"Windows\Fonts\a.ttf").unwrap(),
            }],
        }),
    });
    data.insert((id, Some("file".into())), bytes(300, 5));
    (m, data)
}

fn write_enc(
    m: &Manifest,
    files: &Files,
    sink: &mut Mem,
    key: &PackageKey,
) -> Result<PackageIndex, ModelError> {
    write_core(
        m,
        |item| Ok(Data(files, item.id)),
        sink,
        CHUNK,
        Some(key),
        None,
    )
}

fn encrypted(m: &Manifest, files: &Files) -> Mem {
    let mut mem = Mem::default();
    write_enc(m, files, &mut mem, &key_for(&m.package_id)).unwrap();
    mem
}

fn plain(m: &Manifest, files: &Files) -> Mem {
    let mut mem = Mem::default();
    write(m, files, &mut mem, CHUNK).unwrap();
    mem
}

fn index_of(mem: &Mem) -> PackageIndex {
    serde_json::from_slice(&mem.blobs[INDEX]).unwrap()
}

fn read(
    reader: &mut PackageReader<Mem>,
    id: ItemId,
    name: Option<&str>,
) -> Result<Vec<u8>, String> {
    let mut data = reader.item_data(id).ok_or("không có dữ liệu")?;
    let mut out = vec![];
    data.stream(name)
        .map_err(|e| e.to_string())?
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

/// Lỗi đầu tiên khi đọc lần lượt mọi luồng.
fn read_error(mut reader: PackageReader<Mem>, files: &Files) -> String {
    for (id, name) in files.keys() {
        if let Err(e) = read(&mut reader, *id, name.as_deref()) {
            no_secret(&e);
            return e;
        }
    }
    panic!("đọc được hết, không có lỗi")
}

fn enc_read_error(mem: &Mem, key: &PackageKey, files: &Files) -> String {
    let (_, reader) = PackageReader::open_encrypted(mem.clone(), key).unwrap();
    read_error(reader, files)
}

fn assert_reads_back_enc(mem: &Mem, m: &Manifest, files: &Files) {
    let key = unlock(&mut mem.clone(), &unlock_pw(pw_str())).unwrap();
    let (manifest, mut reader) = PackageReader::open_encrypted(mem.clone(), &key).unwrap();
    assert_eq!(&manifest, m);
    for ((id, name), want) in files {
        let got = read(&mut reader, *id, name.as_deref()).unwrap();
        assert!(got == *want, "{id:?} {name:?}");
    }
}

/// Thay khối `n`, sửa index cho khớp băm/cỡ. `reseal`: ký lại manifest bằng khóa theo index mới
/// (kẻ có khóa; chỉ để thử các lớp kiểm của khối nằm sau lớp xác thực index).
fn replace_chunk(mem: &mut Mem, n: u32, blob: Vec<u8>, reseal: Option<(&PackageKey, &Manifest)>) {
    let mut index = index_of(mem);
    let c = index.chunks.iter_mut().find(|c| c.n == n).unwrap();
    c.blake3 = blake3::hash(&blob).to_hex().to_string();
    c.stored_size = blob.len() as u64;
    mem.blobs.insert(chunk_name(n), blob);
    set_index(mem, &index, reseal);
}

fn set_index(mem: &mut Mem, index: &PackageIndex, reseal: Option<(&PackageKey, &Manifest)>) {
    let json = serde_json::to_vec_pretty(index).unwrap();
    if let Some((key, m)) = reseal {
        let manifest = serde_json::to_vec_pretty(m).unwrap();
        let blob = seal_manifest(key, &json, &manifest).unwrap();
        mem.blobs.insert(MANIFEST.into(), blob);
    }
    mem.blobs.insert(INDEX.into(), json);
}

fn is_corrupt(r: Result<PackageKey, UnlockError>) -> bool {
    match r {
        Err(UnlockError::Corrupt(why)) => {
            no_secret(&why);
            true
        }
        _ => false,
    }
}

// 1.
#[test]
fn encrypted_round_trip_with_ads_and_setting_streams() {
    let (m, files) = sample();
    let key = key_for(ID);
    let mut mem = Mem::default();
    let index = write_enc(&m, &files, &mut mem, &key).unwrap();
    assert!(index.chunks.len() > 3, "file phải trải nhiều khối");
    assert!(mem.finished);
    assert_eq!(mem.puts.last().map(String::as_str), Some(MANIFEST));
    assert_eq!(index_of(&mem), index, "index.json để rõ");
    for (name, blob) in &mem.blobs {
        assert_eq!(is_encrypted_blob(blob), name != INDEX, "{name}");
        let leaked = blob.windows(SECRET.len()).any(|w| w == SECRET.as_bytes());
        assert!(!leaked, "{name} lộ bản rõ");
    }
    for c in &index.chunks {
        let blob = &mem.blobs[&chunk_name(c.n)];
        assert_eq!(blob.len() as u64, c.stored_size);
        assert_eq!(
            blake3::hash(blob).to_hex().as_str(),
            c.blake3,
            "băm là của blob mã hóa"
        );
    }
    let want = Encryption::Encrypted {
        params: KdfParams::TEST,
    };
    assert_eq!(encryption(&mut mem.clone()).unwrap(), want);
    assert_reads_back_enc(&mem, &m, &files);
    let (_, reader) = PackageReader::open_encrypted(mem, &key).unwrap();
    assert!(reader.encrypted());
}

// 1. (tham số mặc định)
#[test]
fn default_params_round_trip() {
    let (m, files) = package(vec![(
        bytes(100, 1),
        vec![("Zone.Identifier", bytes(5, 2))],
    )]);
    let t = Instant::now();
    let key = PackageKey::derive(&pw(), &m.package_id).unwrap();
    println!(
        "Argon2 tham số mặc định: {:.2} s",
        t.elapsed().as_secs_f64()
    );
    assert_eq!(key.params(), KdfParams::DEFAULT);
    assert_eq!(key.package_id(), ID);
    let mut mem = Mem::default();
    write_package_encrypted(&m, |it| Ok(Data(&files, it.id)), &mut mem, &key).unwrap();
    let want = Encryption::Encrypted {
        params: KdfParams::DEFAULT,
    };
    assert_eq!(encryption(&mut mem.clone()).unwrap(), want);
    assert_reads_back_enc(&mem, &m, &files);
}

// 2.
#[test]
fn wrong_password_and_no_downgrade() {
    let (m, files) = sample();
    let mem = encrypted(&m, &files);
    let wrong = unlock(&mut mem.clone(), &unlock_pw(&wrong_pw_str()));
    assert!(
        matches!(wrong, Err(UnlockError::WrongPassword)),
        "{wrong:?}"
    );
    let err = PackageReader::open(mem.clone()).err().unwrap();
    assert!(
        matches!(&err, ModelError::InvalidPackage(w) if w.contains("cần mật khẩu")),
        "{err}"
    );

    let plain = plain(&m, &files);
    assert_eq!(encryption(&mut plain.clone()).unwrap(), Encryption::Plain);
    let r = unlock(&mut plain.clone(), &pw());
    assert!(matches!(r, Err(UnlockError::NotEncrypted)), "{r:?}");
    // Đã `unlock` xong thì gói bị tráo bằng gói rõ cùng mã gói: không hạ cấp.
    let key = unlock(&mut mem.clone(), &pw()).unwrap();
    let err = PackageReader::open_encrypted(plain, &key).err().unwrap();
    assert!(
        matches!(&err, ModelError::InvalidPackage(w) if w.contains("không mã hóa")),
        "{err}"
    );
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Want {
    NotEncrypted,
    WrongPassword,
    Corrupt,
}

// 3. (manifest)
#[test]
fn tampered_manifest_fails_with_the_right_error() {
    let (m, files) = sample();
    let mem = encrypted(&m, &files);
    let key = unlock(&mut mem.clone(), &pw()).unwrap();
    let len = mem.blobs[MANIFEST].len();
    // (trường, vị trí, xor, lỗi, có chạy Argon2). Tham số thử: m = 8192, t = 1, p = 1.
    let cases = [
        ("magic", 0, 1, Want::NotEncrypted, false),
        ("m trong giới hạn", 8, 1, Want::WrongPassword, true),
        ("m ngoài giới hạn", 11, 0x80, Want::Corrupt, false),
        ("t trong giới hạn", 12, 3, Want::WrongPassword, true),
        ("t ngoài giới hạn", 12, 6, Want::Corrupt, false),
        ("p", 16, 1, Want::Corrupt, false),
        ("salt", 25, 1, Want::Corrupt, false),
        ("check", 40, 1, Want::WrongPassword, true),
        ("raw_len", 68, 1, Want::Corrupt, false),
        ("bản mã", HEADER_LEN + 5, 1, Want::Corrupt, true),
        ("thẻ", len - 1, 1, Want::Corrupt, true),
    ];
    for (what, at, xor, want, runs_kdf) in cases {
        let mut bad = mem.clone();
        bad.blobs.get_mut(MANIFEST).unwrap()[at] ^= xor;
        let before = argon2_runs();
        let got = match unlock(&mut bad.clone(), &pw()) {
            Err(UnlockError::NotEncrypted) => Want::NotEncrypted,
            Err(UnlockError::WrongPassword) => Want::WrongPassword,
            Err(UnlockError::Corrupt(why)) => {
                no_secret(&why);
                Want::Corrupt
            }
            other => panic!("{what}: {other:?}"),
        };
        assert_eq!(got, want, "{what}");
        assert_eq!(
            argon2_runs() - before,
            usize::from(runs_kdf),
            "{what}: Argon2"
        );
        let err = PackageReader::open_encrypted(bad, &key).err().unwrap();
        assert!(
            matches!(err, ModelError::InvalidPackage(_)),
            "{what}: {err}"
        );
        no_secret(&err.to_string());
    }
}

// 3. (index)
#[test]
fn edited_index_is_rejected_even_when_still_valid() {
    let (m, files) = package(vec![(bytes(50, 1), vec![]), (bytes(50, 2), vec![])]);
    let mem = encrypted(&m, &files);
    let key = unlock(&mut mem.clone(), &pw()).unwrap();

    // Một byte khoảng trắng: cùng nghĩa JSON, khác byte đã lưu.
    let mut a = mem.clone();
    let ix = a.blobs.get_mut(INDEX).unwrap();
    let sp = ix.iter().position(|&b| b == b' ').unwrap();
    ix[sp] = b'\t';
    assert_eq!(index_of(&a), index_of(&mem));
    assert!(is_corrupt(unlock(&mut a.clone(), &pw())));
    assert!(PackageReader::open_encrypted(a, &key).is_err());

    // Ghép dữ liệu hai file cùng cỡ theo thứ tự khác: `validate` vẫn qua.
    let mut index = index_of(&mem);
    for s in &mut index.segments {
        s.item = ItemId(3 - s.item.0);
    }
    validate(&m, &index, None).unwrap();
    let mut b = mem.clone();
    set_index(&mut b, &index, None);
    assert!(is_corrupt(unlock(&mut b.clone(), &pw())));
    assert!(PackageReader::open_encrypted(b, &key).is_err());
}

// 3. (khối)
#[test]
fn tampered_chunk_fails_on_every_field() {
    let (m, files) = sample();
    let key = key_for(ID);
    let mut mem = Mem::default();
    write_enc(&m, &files, &mut mem, &key).unwrap();
    let blob = mem.blobs[&chunk_name(1)].clone();
    let cases = [
        ("magic", 0, "lẫn khối của gói khác"),
        ("m", 8, "không cùng khóa với manifest"),
        ("t", 12, "không cùng khóa với manifest"),
        ("p", 16, "không cùng khóa với manifest"),
        ("salt", 25, "không cùng khóa với manifest"),
        ("check", 40, "không cùng khóa với manifest"),
        ("raw_len", 68, "sai thẻ xác thực"),
        ("bản mã", HEADER_LEN + 2, "sai thẻ xác thực"),
        ("thẻ", blob.len() - 1, "sai thẻ xác thực"),
    ];
    for (what, at, want) in cases {
        let mut bad = blob.clone();
        bad[at] ^= 1;
        // Index không sửa: bắt ở băm, trước mọi bước khác.
        let mut a = mem.clone();
        a.blobs.insert(chunk_name(1), bad.clone());
        let err = enc_read_error(&a, &key, &files);
        assert!(err.contains("khối 1 sai băm"), "{what}: {err}");
        assert!(check_complete(&mut a, ID).is_err(), "{what}");
        // Index sửa cho khớp: manifest gắn băm index nên mở khóa thất bại.
        let mut b = mem.clone();
        replace_chunk(&mut b, 1, bad.clone(), None);
        assert!(is_corrupt(unlock(&mut b, &pw())), "{what}");
        // Manifest ký lại theo index mới: lớp kiểm của khối báo đúng loại lỗi.
        let mut c = mem.clone();
        replace_chunk(&mut c, 1, bad, Some((&key, &m)));
        unlock(&mut c.clone(), &pw()).unwrap();
        let err = enc_read_error(&c, &key, &files);
        assert!(
            err.contains("khối 1") && err.contains(want),
            "{what}: {err}"
        );
    }

    // `raw_len` của header (đã xác thực) khác `raw_size` của index.
    let raw = index_of(&mem).chunks[1].raw_size;
    let frame = zstd::bulk::compress(&vec![0; raw as usize], 1).unwrap();
    let lying = seal_chunk(&key, 1, raw + 1, &frame).unwrap();
    let mut d = mem.clone();
    replace_chunk(&mut d, 1, lying, Some((&key, &m)));
    let err = enc_read_error(&d, &key, &files);
    assert!(err.contains("khối 1 có header sai kích thước gốc"), "{err}");
    assert!(check_complete(&mut d, ID).is_err());
}

// 4.
#[test]
fn swapped_chunks_and_blobs_from_another_package_fail() {
    let (m, files) = sample();
    let key = key_for(ID);
    let mut mem = Mem::default();
    write_enc(&m, &files, &mut mem, &key).unwrap();
    let b0 = mem.blobs[&chunk_name(0)].clone();
    let b1 = mem.blobs[&chunk_name(1)].clone();

    let mut swapped = mem.clone();
    replace_chunk(&mut swapped, 0, b1.clone(), None);
    replace_chunk(&mut swapped, 1, b0.clone(), None);
    assert!(is_corrupt(unlock(&mut swapped, &pw())));
    // Kể cả khi manifest ký lại theo index mới: tên blob nằm trong AAD.
    let mut resealed = mem.clone();
    replace_chunk(&mut resealed, 0, b1, Some((&key, &m)));
    replace_chunk(&mut resealed, 1, b0, Some((&key, &m)));
    let err = enc_read_error(&resealed, &key, &files);
    assert!(err.contains("sai thẻ xác thực"), "{err}");

    // Gói khác, cùng mật khẩu, cùng dữ liệu: salt/khóa khác nên blob khác.
    let mut other_m = m.clone();
    other_m.package_id = "goi-khac".into();
    let mut other = Mem::default();
    write_enc(&other_m, &files, &mut other, &key_for("goi-khac")).unwrap();
    let foreign = other.blobs[&chunk_name(0)].clone();
    assert_ne!(foreign, mem.blobs[&chunk_name(0)]);
    let mut a = mem.clone();
    replace_chunk(&mut a, 0, foreign.clone(), None);
    assert!(is_corrupt(unlock(&mut a, &pw())));
    let mut b = mem.clone();
    replace_chunk(&mut b, 0, foreign, Some((&key, &m)));
    let err = enc_read_error(&b, &key, &files);
    assert!(err.contains("không cùng khóa với manifest"), "{err}");
    // Manifest của gói khác: salt không khớp mã gói → hỏng, chưa chạy Argon2.
    let mut c = mem.clone();
    c.blobs
        .insert(MANIFEST.into(), other.blobs[MANIFEST].clone());
    let before = argon2_runs();
    assert!(is_corrupt(unlock(&mut c, &pw())));
    assert_eq!(argon2_runs(), before);
}

// 5.
#[test]
fn mixed_plain_and_encrypted_blobs_are_rejected() {
    let (m, files) = sample();
    let key = key_for(ID);
    let mut enc = Mem::default();
    write_enc(&m, &files, &mut enc, &key).unwrap();
    let plain = plain(&m, &files);
    let enc1 = enc.blobs[&chunk_name(1)].clone();
    let plain1 = plain.blobs[&chunk_name(1)].clone();

    // Gói rõ có một khối mã hóa.
    let mut a = plain.clone();
    replace_chunk(&mut a, 1, enc1, None);
    let (_, reader) = PackageReader::open(a.clone()).unwrap();
    let err = read_error(reader, &files);
    assert!(
        err.contains("khối 1") && err.contains("lẫn khối của gói khác"),
        "{err}"
    );
    let err = check_complete(&mut a, ID).unwrap_err().to_string();
    assert!(err.contains("lẫn khối của gói khác"), "{err}");

    // Gói mã hóa có một khối rõ (manifest ký theo index mới).
    let mut b = enc.clone();
    replace_chunk(&mut b, 1, plain1, Some((&key, &m)));
    unlock(&mut b.clone(), &pw()).unwrap();
    let err = enc_read_error(&b, &key, &files);
    assert!(
        err.contains("khối 1") && err.contains("lẫn khối của gói khác"),
        "{err}"
    );
    let err = check_complete(&mut b, ID).unwrap_err().to_string();
    assert!(err.contains("lẫn khối của gói khác"), "{err}");

    // Khối mã bằng mật khẩu khác (khác `check`), hoặc tham số khác (cùng mật khẩu).
    let other_pw = Password::new("other-password".into()).unwrap();
    let other_params = KdfParams {
        m_kib: 8200,
        ..KdfParams::TEST
    };
    let others = [
        PackageKey::derive_for_test(&other_pw, ID),
        PackageKey::derive_with(&pw(), ID, other_params).unwrap(),
    ];
    for other in others {
        let mut c = Mem::default();
        write_enc(&m, &files, &mut c, &other).unwrap();
        let mut d = enc.clone();
        replace_chunk(&mut d, 1, c.blobs[&chunk_name(1)].clone(), Some((&key, &m)));
        let err = enc_read_error(&d, &key, &files);
        assert!(
            err.contains("khối 1") && err.contains("không cùng khóa với manifest"),
            "{err}"
        );
        let err = check_complete(&mut d, ID).unwrap_err().to_string();
        assert!(err.contains("không cùng khóa với manifest"), "{err}");
    }
}

// 6.
#[test]
fn out_of_range_params_fail_before_argon2() {
    let (m, files) = sample();
    let mem = encrypted(&m, &files);
    let base = KdfParams::TEST;
    let cases = [
        KdfParams {
            m_kib: 4 * 1024 * 1024, // 4 GiB
            ..base
        },
        KdfParams { t: 1000, ..base },
        KdfParams { p: 0, ..base },
        KdfParams {
            m_kib: 8191,
            ..base
        },
        KdfParams {
            m_kib: 262_145,
            ..base
        },
        KdfParams { t: 0, ..base },
        KdfParams { t: 7, ..base },
        KdfParams { p: 9, ..base },
    ];
    for p in cases {
        assert!(!p.within_read_limits(), "{p:?}");
        let mut bad = mem.clone();
        bad.blobs.insert(MANIFEST.into(), fake_manifest(ID, p));
        let (t, before) = (Instant::now(), argon2_runs());
        assert!(is_corrupt(unlock(&mut bad.clone(), &pw())), "{p:?}");
        assert_eq!(argon2_runs(), before, "{p:?}");
        assert!(t.elapsed() < Duration::from_secs(1), "{p:?}");
        assert!(encryption(&mut bad.clone()).is_err(), "{p:?}");
        assert!(check_complete(&mut bad, ID).is_err(), "{p:?}");
        let r = PackageKey::derive_with(&pw(), ID, p);
        assert!(r.is_err(), "{p:?}");
        assert_eq!(argon2_runs(), before, "{p:?}");
    }
}

// 6. (biên trên)
#[test]
#[ignore = "biên trên Argon2 (256 MiB, t = 6, p = 8): lâu ở bản debug, chạy tay"]
fn upper_bound_params_run() {
    let p = KdfParams {
        m_kib: 262_144,
        t: 6,
        p: 8,
    };
    assert!(p.within_read_limits());
    let t = Instant::now();
    let key = PackageKey::derive_with(&pw(), ID, p).unwrap();
    println!("Argon2 biên trên: {:.2} s", t.elapsed().as_secs_f64());
    assert_eq!(key.params(), p);
}

// 7.
#[test]
fn encrypted_writes_are_deterministic_for_resume() {
    let (m, files) = sample();
    let key = key_for(ID);
    let mut first = Mem::default();
    write_enc(&m, &files, &mut first, &key).unwrap();

    let mut again = first.clone();
    again.puts.clear();
    write_enc(&m, &files, &mut again, &key).unwrap();
    assert_eq!(again.puts, [INDEX, MANIFEST], "không gửi lại khối nào");
    assert_eq!(again.blobs, first.blobs);
    // Lần chạy sau suy lại khóa từ cùng mật khẩu: cùng blob.
    let mut third = Mem::default();
    write_enc(&m, &files, &mut third, &key_for(ID)).unwrap();
    assert_eq!(third.blobs, first.blobs);

    // Sửa nội dung giữ nguyên cỡ: chỉ khối chứa byte đó đổi.
    let mut changed = files.clone();
    changed.get_mut(&(ItemId(2), None)).unwrap()[5] ^= 0xff;
    let mut c = first.clone();
    c.puts.clear();
    let index = write_enc(&m, &changed, &mut c, &key).unwrap();
    let seg = index
        .segments
        .iter()
        .find(|s| s.item == ItemId(2) && s.stream.is_none() && s.file_offset <= 5)
        .unwrap();
    let differ: Vec<u32> = index
        .chunks
        .iter()
        .map(|ch| ch.n)
        .filter(|&n| c.blobs[&chunk_name(n)] != first.blobs[&chunk_name(n)])
        .collect();
    assert_eq!(differ, [seg.chunk]);
    assert_eq!(
        c.puts,
        [chunk_name(seg.chunk), INDEX.into(), MANIFEST.into()]
    );
    assert_reads_back_enc(&c, &m, &changed);

    // Thêm một byte: dòng byte dịch đi. Đọc lại đúng; khối có bản rõ khác thì blob khác.
    let (m2, files2) = {
        let mut f = files.clone();
        f.get_mut(&(ItemId(1), None)).unwrap().push(7);
        let mut m2 = m.clone();
        if let ItemKind::File(fi) = &mut m2.items[1].kind {
            fi.size += 1;
        }
        (m2, f)
    };
    let mut d = Mem::default();
    write_enc(&m2, &files2, &mut d, &key).unwrap();
    assert_reads_back_enc(&d, &m2, &files2);
    let rk = key.read_key();
    let plain_of = |mem: &Mem, n: u32| {
        let mut blob = mem.blobs[&chunk_name(n)].clone();
        let (frame, _) = crypt::open_chunk(&rk, n, &mut blob).unwrap();
        zstd::bulk::decompress(&blob[frame], CHUNK).unwrap()
    };
    let common = index_of(&first).chunks.len().min(index_of(&d).chunks.len()) as u32;
    let mut changed_chunks = 0;
    for n in 0..common {
        if plain_of(&first, n) != plain_of(&d, n) {
            changed_chunks += 1;
            assert_ne!(
                first.blobs[&chunk_name(n)],
                d.blobs[&chunk_name(n)],
                "khối {n}"
            );
        }
    }
    assert!(changed_chunks > 1, "dữ liệu dịch đi phải đổi nhiều khối");
}

// 8.
#[test]
fn password_is_nfc_normalized_and_length_checked() {
    let word = format!("Mật khẩu-{}", pw_str());
    let nfc: String = word.nfc().collect();
    let nfd: String = word.nfd().collect();
    assert_ne!(nfc, nfd);
    let a = PackageKey::derive_for_test(&Password::new(nfc).unwrap(), ID);
    let b = PackageKey::derive_for_test(&Password::new(nfd).unwrap(), ID);
    let probe = |k: &PackageKey| seal_chunk(k, 0, 1, b"x").unwrap();
    assert_eq!(probe(&a), probe(&b), "NFC và NFD phải ra cùng khóa");
    assert_ne!(probe(&a), probe(&key_for(ID)), "khác mật khẩu, khác khóa");
    // Không cắt khoảng trắng.
    let spaced = PackageKey::derive_for_test(&Password::new(format!(" {}", pw_str())).unwrap(), ID);
    assert_ne!(probe(&spaced), probe(&key_for(ID)));

    let too_short = |s: String| Password::new(s).err() == Some(PasswordError::TooShort);
    assert!(too_short(String::new()));
    assert!(too_short("1234567".into()));
    assert!(too_short("ẩẩẩẩẩẩẩ".into()), "đếm ký tự, không đếm byte");
    assert!(too_short("ẩẩẩẩẩẩẩ".nfd().collect()), "đếm sau NFC");
    assert!(Password::new("12345678".into()).is_ok());
    assert!(Password::new("ẩẩẩẩẩẩẩẩ".nfd().collect()).is_ok());
    // Mật khẩu mở gói không kiểm độ dài, nhưng không dùng để ghi gói được.
    let short = Password::for_unlock("1234567".into());
    let err = PackageKey::derive(&short, ID).unwrap_err();
    assert!(err.to_string().contains("ít nhất 8 ký tự"), "{err}");
}

// 9.
#[test]
fn debug_output_hides_secrets() {
    let password = pw();
    let key = key_for(ID);
    assert_eq!(format!("{password:?}"), "<ẩn>");
    assert_eq!(format!("{key:?}"), "<ẩn>");
    let (m, files) = sample();
    let mem = encrypted(&m, &files);
    let wrong = unlock(&mut mem.clone(), &unlock_pw(&wrong_pw_str()))
        .err()
        .unwrap();
    let mut corrupt = mem.clone();
    corrupt.blobs.get_mut(MANIFEST).unwrap()[HEADER_LEN] ^= 1;
    let corrupt = unlock(&mut corrupt, &pw()).err().unwrap();
    for e in [wrong, corrupt, UnlockError::NotEncrypted] {
        let text = format!("{e:?} {e}");
        no_secret(&text);
        assert!(!text.contains(&wrong_pw_str()), "{text}");
    }
    assert_eq!(
        UnlockError::WrongPassword.to_string(),
        "Mật khẩu không đúng, hoặc thông tin khóa trong gói bị hỏng."
    );
}

// 10.
#[test]
fn key_for_another_package_is_refused() {
    let (m, files) = sample();
    let other = key_for("goi-khac");
    let mut mem = Mem::default();
    let err = write_package_encrypted(&m, |it| Ok(Data(&files, it.id)), &mut mem, &other)
        .unwrap_err()
        .to_string();
    assert!(err.contains("không thuộc gói này"), "{err}");
    assert!(mem.puts.is_empty(), "từ chối trước khi ghi gì");
    // Mã gói không phân biệt hoa thường.
    let upper = key_for("GOI-THU");
    assert_eq!(upper.package_id(), ID);
    write_enc(&m, &files, &mut Mem::default(), &upper).unwrap();

    let enc = encrypted(&m, &files);
    let err = PackageReader::open_encrypted(enc, &other).err().unwrap();
    assert!(err.to_string().contains("không thuộc gói này"), "{err}");
}

// 11. (gói rõ)
#[test]
fn check_complete_on_plain_package_keeps_full_checks() {
    let (m, files) = sample();
    let pkg = plain(&m, &files);
    let ok = |mut mem: Mem, id: &str| check_complete(&mut mem, id);
    let err = |mem: Mem, id: &str| ok(mem, id).unwrap_err().to_string();
    assert_eq!(ok(pkg.clone(), ID).unwrap(), Completeness::Verified);
    assert_eq!(ok(pkg.clone(), "GOI-THU").unwrap(), Completeness::Verified);

    let mut a = pkg.clone();
    a.blobs.insert(MANIFEST.into(), b"{}".to_vec());
    assert!(err(a, ID).contains("manifest.json hỏng"));
    let mut bad_path = m.clone();
    if let ItemKind::File(f) = &mut bad_path.items[1].kind {
        f.path.rel = r"..\..\Windows\x".into();
    }
    let mut b = pkg.clone();
    b.blobs
        .insert(MANIFEST.into(), serde_json::to_vec(&bad_path).unwrap());
    assert!(ok(b, ID).is_err());
    assert!(err(pkg.clone(), "goi-khac").contains("gói khác"));
    let mut c = pkg.clone();
    c.blobs.remove(MANIFEST);
    assert!(err(c, ID).contains("manifest.json"));
    let mut d = pkg.clone();
    d.blobs.remove(&chunk_name(1));
    assert!(err(d, ID).contains("thiếu khối"));
    // Sửa một byte giữ nguyên cỡ (nhật ký bên nhận không đổi): băm lại byte thật nên bị bắt.
    let mut e = pkg.clone();
    e.blobs.get_mut(&chunk_name(1)).unwrap()[3] ^= 1;
    assert!(err(e, ID).contains("khối 1 sai băm"));
}

// 11. (gói mã hóa)
#[test]
fn check_complete_on_encrypted_package_is_received_unverified() {
    let (m, files) = sample();
    let key = key_for(ID);
    let mut pkg = Mem::default();
    let index = write_enc(&m, &files, &mut pkg, &key).unwrap();
    let ok = |mut mem: Mem, id: &str| check_complete(&mut mem, id);
    let err = |mem: Mem, id: &str| {
        let e = ok(mem, id).unwrap_err().to_string();
        no_secret(&e);
        e
    };
    // Gói hợp lệ: `raw_len` của khối ≠ 0 và khác nhau giữa các khối, của manifest = 0.
    let raws: Vec<u64> = index.chunks.iter().map(|c| c.raw_size).collect();
    assert!(
        raws.iter().all(|&r| r > 0) && raws.iter().any(|&r| r != raws[0]),
        "{raws:?}"
    );
    assert_eq!(pkg.blobs[MANIFEST][68..76], [0; 8]);
    assert_eq!(
        ok(pkg.clone(), ID).unwrap(),
        Completeness::ReceivedUnverified
    );

    let mut a = pkg.clone();
    a.blobs.remove(&chunk_name(2));
    assert!(err(a, ID).contains("thiếu khối"));
    let mut b = pkg.clone();
    b.blobs.get_mut(&chunk_name(2)).unwrap()[HEADER_LEN + 1] ^= 1;
    assert!(err(b, ID).contains("khối 2 sai băm"));
    let mut c = pkg.clone();
    c.blobs.remove(MANIFEST);
    assert!(err(c, ID).contains("manifest.json"));
    // Header khối khác header manifest (khóa khác), index đã sửa cho khớp băm.
    let mut other = Mem::default();
    let other_key =
        PackageKey::derive_for_test(&Password::new("other-password".into()).unwrap(), ID);
    write_enc(&m, &files, &mut other, &other_key).unwrap();
    let mut d = pkg.clone();
    replace_chunk(&mut d, 2, other.blobs[&chunk_name(2)].clone(), None);
    assert!(err(d, ID).contains("không cùng khóa với manifest"));
    // `index.package_id` khác tên thư mục.
    assert!(err(pkg.clone(), "goi-khac").contains("gói khác"));
    let mut e = pkg.clone();
    let mut ix = index.clone();
    ix.package_id = "goi-khac".into();
    set_index(&mut e, &ix, None);
    assert!(err(e, ID).contains("gói khác"));
    // Manifest với salt của mã gói khác.
    let mut f = pkg.clone();
    f.blobs
        .insert(MANIFEST.into(), fake_manifest("goi-khac", KdfParams::TEST));
    assert!(err(f, ID).contains("salt"));
}

// 12.
#[test]
fn raw_len_and_encrypted_flag_of_blobs() {
    let (m, files) = sample();
    let enc = encrypted(&m, &files);
    let plain = plain(&m, &files);
    for pkg in [&enc, &plain] {
        for c in index_of(pkg).chunks {
            assert_eq!(
                blob_raw_len(&chunk_name(c.n), &pkg.blobs[&chunk_name(c.n)]),
                c.raw_size
            );
        }
        assert_eq!(blob_raw_len(MANIFEST, &pkg.blobs[MANIFEST]), 0);
        assert_eq!(blob_raw_len(INDEX, &pkg.blobs[INDEX]), 0);
        assert!(!is_encrypted_blob(&pkg.blobs[INDEX]));
    }
    assert!(is_encrypted_blob(&enc.blobs[MANIFEST]));
    assert!(is_encrypted_blob(&enc.blobs[&chunk_name(0)]));
    assert!(!is_encrypted_blob(&plain.blobs[MANIFEST]));
    assert!(!is_encrypted_blob(&plain.blobs[&chunk_name(0)]));
    assert_eq!(blob_raw_len(&chunk_name(0), b"TOSENC01"), 0, "header cụt");
    assert_eq!(blob_raw_len(&chunk_name(0), b"rac"), 0);
}

// 13.
#[test]
fn errors_from_decrypted_manifest_do_not_quote_it() {
    let (m, files) = sample();
    let key = key_for(ID);
    let mut mem = Mem::default();
    write_enc(&m, &files, &mut mem, &key).unwrap();
    let index_json = mem.blobs[INDEX].clone();
    let mut good: serde_json::Value = serde_json::to_value(&m).unwrap();
    good["schema_version"] = SECRET.into();
    let cases = [
        serde_json::to_vec(&good).unwrap(),
        format!(r#"{{"package_id": "{SECRET}""#).into_bytes(),
        format!("{SECRET} khong phai JSON").into_bytes(),
    ];
    for json in cases {
        let mut bad = mem.clone();
        bad.blobs.insert(
            MANIFEST.into(),
            seal_manifest(&key, &index_json, &json).unwrap(),
        );
        let Err(UnlockError::Corrupt(why)) = unlock(&mut bad.clone(), &pw()) else {
            panic!("phải là Corrupt");
        };
        no_secret(&why);
        assert!(why.contains("manifest.json"), "{why}");
        let err = PackageReader::open_encrypted(bad, &key)
            .err()
            .unwrap()
            .to_string();
        no_secret(&err);
    }
}

/// Sink không cài `prune` (mặc định của trait: `Unsupported`).
struct NoPrune<'a>(&'a mut Mem);

impl PackageSink for NoPrune<'_> {
    fn put(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        self.0.put(name, data)
    }
    fn has(&mut self, name: &str, blake3: &str) -> io::Result<bool> {
        self.0.has(name, blake3)
    }
    fn finish(&mut self) -> io::Result<()> {
        self.0.finish()
    }
}

/// Ghi thứ tự các lần gọi; `prune_fails`: `prune` báo lỗi đĩa.
struct Logged<'a> {
    mem: &'a mut Mem,
    calls: Vec<String>,
    prune_fails: bool,
}

impl PackageSink for Logged<'_> {
    fn put(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        self.calls.push(format!("put {name}"));
        self.mem.put(name, data)
    }
    fn has(&mut self, name: &str, blake3: &str) -> io::Result<bool> {
        self.mem.has(name, blake3)
    }
    fn finish(&mut self) -> io::Result<()> {
        self.calls.push("finish".into());
        self.mem.finish()
    }
    fn prune(&mut self, keep: &PackageIndex) -> io::Result<()> {
        self.calls.push("prune".into());
        if self.prune_fails {
            return Err(io::Error::other("đĩa lỗi khi dọn"));
        }
        self.mem.prune(keep)
    }
}

// 14.
#[test]
fn writer_prunes_once_after_index_and_before_manifest() {
    let (m, files) = sample();
    let key = key_for(ID);
    for key in [None, Some(&key)] {
        let mut mem = Mem::default();
        mem.blobs.insert(chunk_name(999), b"khoi thua".to_vec());
        let mut sink = Logged {
            mem: &mut mem,
            calls: vec![],
            prune_fails: false,
        };
        write_core(
            &m,
            |it| Ok(Data(&files, it.id)),
            &mut sink,
            CHUNK,
            key,
            None,
        )
        .unwrap();
        let tail = &sink.calls[sink.calls.len() - 4..];
        assert_eq!(
            tail,
            ["put index.json", "prune", "put manifest.json", "finish"]
        );
        assert_eq!(sink.calls.iter().filter(|c| *c == "prune").count(), 1);
        assert!(
            !mem.blobs.contains_key(&chunk_name(999)),
            "khối thừa đã dọn"
        );

        let mut failed = Mem::default();
        let mut sink = Logged {
            mem: &mut failed,
            calls: vec![],
            prune_fails: true,
        };
        let err = write_core(
            &m,
            |it| Ok(Data(&files, it.id)),
            &mut sink,
            CHUNK,
            key,
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("đĩa lỗi khi dọn"), "{err}");
        assert_eq!(sink.calls.last().map(String::as_str), Some("prune"));
        assert!(
            !failed.blobs.contains_key(MANIFEST),
            "prune lỗi thì chưa có manifest"
        );
    }
}

// 17.
#[test]
fn default_prune_is_unsupported_and_fatal_only_for_encrypted_packages() {
    let (m, files) = sample();
    let mut mem = Mem::default();
    let err = write_core(
        &m,
        |it| Ok(Data(&files, it.id)),
        &mut NoPrune(&mut mem),
        CHUNK,
        Some(&key_for(ID)),
        None,
    )
    .unwrap_err();
    assert!(
        matches!(&err, ModelError::Io(e) if e.kind() == io::ErrorKind::Unsupported),
        "{err}"
    );
    assert!(!mem.blobs.contains_key(MANIFEST));

    let mut mem = Mem::default();
    write_core(
        &m,
        |it| Ok(Data(&files, it.id)),
        &mut NoPrune(&mut mem),
        CHUNK,
        None,
        None,
    )
    .unwrap();
    assert!(mem.finished && mem.blobs.contains_key(MANIFEST));
}

// 15.
#[test]
fn aead_matches_rfc_8452_vector() {
    // RFC 8452 phụ lục C.2 (AEAD_AES_256_GCM_SIV), ca có AAD = 01, bản rõ 8 byte.
    let mut key = [0; 32];
    key[0] = 1;
    let mut nonce = [0; 12];
    nonce[0] = 3;
    let mut buf = [2, 0, 0, 0, 0, 0, 0, 0];
    let tag = aead_seal(&key, &nonce, &[1], &mut buf).unwrap();
    let mut out = buf.to_vec();
    out.extend_from_slice(&tag);
    let want = "1de22967237a813291213f267e3b452f02d01ae33e4ec854";
    assert_eq!(hex(&out), want);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Khóa định dạng: mật khẩu, mã gói, bản rõ cố định → băm blob mã hóa cố định. Đổi thuật toán,
/// chuỗi ngữ cảnh, header hay AAD đều làm test này đỏ.
#[test]
fn format_test_vector() {
    const PACKAGE: &str = "00112233445566778899aabbccddeeff";
    // Đầu vào cố định của vector định dạng (như vector RFC), không phải mật khẩu thật.
    const VECTOR_PW: &str = "test-password";
    let key = PackageKey::derive_for_test(&Password::new(VECTOR_PW.into()).unwrap(), PACKAGE);
    let blob = seal_chunk(&key, 3, 23, b"transfer-os test vector").unwrap();
    assert_eq!(blob.len(), HEADER_LEN + 23 + 16);
    assert_eq!(&blob[..8], b"TOSENC01");
    let manifest = seal_manifest(&key, b"{}", b"{\"x\":1}").unwrap();
    let got = (
        blake3::hash(&blob).to_hex().to_string(),
        blake3::hash(&manifest).to_hex().to_string(),
    );
    assert_eq!(got.0, CHUNK_VECTOR);
    assert_eq!(got.1, MANIFEST_VECTOR);
}

const CHUNK_VECTOR: &str = "689851356953cbd3d797f049bcc5157fd96a28453714fd304bd5ac97481caeec";
const MANIFEST_VECTOR: &str = "e09e8594516fc8c5676bb385805c4887b10082dcec342201cfd96bb7011a8e3a";

/// Nguồn trả blob `name` lớn hơn trần một byte (toàn 0: hệ điều hành cấp trang lười, test
/// nhanh), các blob khác lấy từ `inner`.
struct Oversized<'a> {
    inner: &'a Mem,
    name: &'static str,
}

impl PackageSource for Oversized<'_> {
    fn list(&mut self) -> io::Result<Vec<String>> {
        Ok(self.inner.blobs.keys().cloned().collect())
    }
    fn get(&mut self, name: &str) -> io::Result<Vec<u8>> {
        if name == self.name {
            return Ok(vec![0; MAX_METADATA_BLOB + 1]);
        }
        self.inner.clone().get(name)
    }
}

/// Chạy `f`, đòi xong dưới 1 giây và không chạy Argon2 (ADR 0015, Kiểm tra mục 16).
fn fast<T>(what: &str, f: impl FnOnce() -> T) -> T {
    let (started, before) = (Instant::now(), argon2_runs());
    let out = f();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{what}: {:?}",
        started.elapsed()
    );
    assert_eq!(argon2_runs(), before, "{what}: không được chạy Argon2");
    out
}

// 16.
#[test]
fn oversized_metadata_is_rejected_before_argon2() {
    let (m, files) = sample();
    let mem = encrypted(&m, &files);

    // index.json, manifest.json lớn hơn trần: gói mã hóa (unlock) và gói rõ (open, check_complete).
    let plain_pkg = plain(&m, &files);
    for name in [INDEX, MANIFEST] {
        for (base, enc) in [(&mem, true), (&plain_pkg, false)] {
            let big = || Oversized { inner: base, name };
            let want = format!("{name} quá lớn");
            if enc || name == MANIFEST {
                let r = fast(name, || unlock(&mut big(), &pw()));
                assert!(
                    matches!(&r, Err(UnlockError::Corrupt(w)) if w.contains(&want)),
                    "{name}: {r:?}"
                );
            }
            if name == MANIFEST {
                let err = fast(name, || encryption(&mut big()))
                    .unwrap_err()
                    .to_string();
                assert!(err.contains(&want), "{err}");
            }
            let err = fast(name, || check_complete(&mut big(), ID))
                .unwrap_err()
                .to_string();
            assert!(err.contains(&want), "{err}");
            if !enc {
                let err = fast(name, || {
                    PackageReader::open(big()).err().unwrap().to_string()
                });
                assert!(err.contains(&want), "{err}");
            }
        }
    }

    // Tên luồng trong index dài hơn 255 byte.
    let mut index = index_of(&mem);
    index.segments[0].stream = Some("a".repeat(MAX_STREAM_NAME + 1));
    let mut long = mem.clone();
    set_index(&mut long, &index, None);
    assert!(fast("tên luồng", || is_corrupt(unlock(
        &mut long.clone(),
        &pw()
    ))));
    assert!(check_complete(&mut long, ID).is_err());
    // Mã gói không theo quy tắc tên thư mục.
    let mut index = index_of(&mem);
    index.package_id = "..\\goi".into();
    let mut bad_id = mem.clone();
    set_index(&mut bad_id, &index, None);
    assert!(fast("mã gói", || is_corrupt(unlock(&mut bad_id, &pw()))));

    // Tên luồng ADS dài trong manifest (gói rõ cũng bị chặn).
    let (mut m2, mut files2) = package(vec![(bytes(10, 1), vec![("ads", bytes(3, 2))])]);
    if let ItemKind::File(f) = &mut m2.items[1].kind {
        f.alt_streams[0].name = "b".repeat(MAX_STREAM_NAME + 1);
    }
    let data = files2.remove(&(ItemId(1), Some("ads".into()))).unwrap();
    files2.insert((ItemId(1), Some("b".repeat(MAX_STREAM_NAME + 1))), data);
    let err = write(&m2, &files2, &mut Mem::default(), CHUNK).unwrap_err();
    assert!(err.to_string().contains("quá dài"), "{err}");
}

// 16. (trần số đoạn: 2^24 đoạn không tạo được trong test, thử cùng hàm với trần nhỏ)
#[test]
fn segment_count_limit() {
    let (m, files) = sample();
    let index = index_of(&encrypted(&m, &files));
    let n = index.segments.len();
    assert!(crate::index_limits_with(&index, n).is_ok());
    let err = crate::index_limits_with(&index, n - 1).unwrap_err();
    assert!(err.to_string().contains("quá nhiều đoạn"), "{err}");
    assert_eq!(MAX_SEGMENTS, 1 << 24);
}

// Bổ sung (Lead-P6): `PackageReader::encrypted` theo hàm dựng.
#[test]
fn reader_reports_how_it_was_opened() {
    let (m, files) = sample();
    let enc = encrypted(&m, &files);
    let key = unlock(&mut enc.clone(), &pw()).unwrap();
    let (_, reader) = PackageReader::open_encrypted(enc, &key).unwrap();
    assert!(reader.encrypted());
    let (_, reader) = PackageReader::open(plain(&m, &files)).unwrap();
    assert!(!reader.encrypted());
}
