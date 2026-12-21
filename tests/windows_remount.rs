#![cfg(windows)]

use rencfs::crypto::Cipher;
use rencfs::encryptedfs::PasswordProvider;
use rencfs::mount::{create_mount_point, MountPoint};
use shush_rs::SecretString;
use std::{fs, io, path::Path};

struct TestPassword;
impl PasswordProvider for TestPassword {
    fn get_password(&self) -> Option<SecretString> {
        Some(SecretString::new(Box::new(
            "temporary test password".to_owned(),
        )))
    }
}

fn denied(operation: &str, result: io::Result<()>) {
    let err = result.expect_err(operation);
    // ERROR_ACCESS_DENIED or ERROR_WRITE_PROTECT, not an unrelated I/O failure.
    assert!(
        matches!(err.raw_os_error(), Some(5 | 19)),
        "{operation}: {err}"
    );
    println!("{operation} denied: {err}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires WinFsp and a free R: drive"]
async fn remount_preserves_data_and_enforces_read_only() {
    let storage = tempfile::tempdir().unwrap();
    let root = Path::new("R:/");
    let old = root.join("original.bin");
    let saved = root.join("saved.bin");
    let bytes: Vec<u8> = (0..131073).map(|n| (n % 251) as u8).collect();
    for phase in 0..3 {
        let read_only = phase == 1;
        assert!(!root.try_exists().unwrap(), "R: must be unused");
        let handle = create_mount_point(
            Path::new("R:"),
            storage.path(),
            Box::new(TestPassword),
            Cipher::ChaCha20Poly1305,
            false,
            false,
            read_only,
        )
        .mount()
        .await
        .unwrap();
        println!("mounted phase {phase}, read_only={read_only}");
        if phase == 0 {
            use io::Write;
            let mut file = fs::File::create_new(&old).unwrap();
            file.write_all(&bytes).unwrap();
            file.sync_all().unwrap();
            drop(file);
            fs::rename(&old, &saved).unwrap();
        }
        assert!(
            fs::read(&saved).unwrap() == bytes,
            "data mismatch in phase {phase}"
        );
        assert!(!old.try_exists().unwrap());
        if read_only {
            denied("create", fs::File::create_new(&old).map(drop));
            denied("overwrite", fs::write(&saved, b"changed"));
            denied("rename", fs::rename(&saved, &old));
            denied("delete", fs::remove_file(&saved));
        }
        if phase == 2 {
            fs::remove_file(&saved).unwrap();
            assert!(!saved.try_exists().unwrap());
        }
        handle.umount().await.unwrap();
    }
}
