use super::{files, worker::RecoveryJob, *};
use files::Directory;
use rusqlite::{
    Connection, OpenFlags,
    backup::{Backup, StepResult},
};
use sha2::{Digest, Sha256};
use std::{fs, os::unix::ffi::OsStrExt, path::Path};

const BACKUP: &str = "rollback.sqlite";
const TEMP: &str = "rollback.part";

fn sqlite_error(error: rusqlite::Error) -> UpdateError {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DiskFull) => UpdateError::NoSpace,
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            UpdateError::Busy
        }
        _ => UpdateError::Integrity("не удалось прочитать или сохранить базу SQLite"),
    }
}

fn database(path: &Path, staging: &Directory) -> Result<PathBuf> {
    let path = files::absolute(path)?;
    files::secure_parents(&path)?;
    files::open_regular(&path)?;
    let path = path.canonicalize()?;
    if path.starts_with(staging.as_path().parent().ok_or(UpdateError::Worker)?) {
        return Err(UpdateError::Unsupported(
            "база SQLite должна находиться вне каталога обновлений",
        ));
    }
    Ok(path)
}

fn copy_database(source: &Path, destination: &Path) -> Result<()> {
    let flags = OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let from = Connection::open_with_flags(source, flags | OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(sqlite_error)?;
    let mut to =
        Connection::open_with_flags(destination, flags | OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(sqlite_error)?;
    to.pragma_update(None, "synchronous", "FULL")
        .map_err(sqlite_error)?;
    let backup = Backup::new(&from, &mut to).map_err(sqlite_error)?;
    match backup.step(-1).map_err(sqlite_error)? {
        StepResult::Done => Ok(()),
        StepResult::Busy | StepResult::Locked => Err(UpdateError::Busy),
        _ => Err(UpdateError::Integrity("неполный снимок SQLite")),
    }
}

fn database_id(path: &Path) -> String {
    crate::hex(&Sha256::digest(path.as_os_str().as_bytes()))
}

pub(super) fn check_trial(
    path: &Path,
    staging: &Directory,
    store: &Directory,
    build: &BuildInfo,
) -> Result<()> {
    let job: RecoveryJob = store.read("job.json")?;
    let id = std::env::var(TRIAL).map_err(|_| UpdateError::Worker)?;
    let status = store.status()?;
    if job.operation_id != id
        || status.operation_id.as_ref() != Some(&id)
        || !valid_operation_id(&id)
        || job.product_id != build.product_id
        || job.rust_target != build.rust_target
        || !build.accepts_data(&job.data_compatibility)
    {
        return Err(UpdateError::Worker);
    }
    if let Some(snapshot) = job.sqlite {
        if snapshot.database_id != database_id(&database(path, staging)?) {
            return Err(UpdateError::Integrity(
                "пробный запуск использует другую базу SQLite",
            ));
        }
    } else if status.state != Stage::RollingBack || build.version != job.previous_version {
        return Err(UpdateError::Integrity(
            "отсутствует снимок для пробного запуска",
        ));
    }
    Ok(())
}

pub(super) fn capture(path: &Path, staging: &Directory) -> Result<worker::DatabaseSnapshot> {
    let db = database(path, staging)?;
    // The SQLite backup API includes committed WAL pages. The destination is
    // private and uses a rollback journal, so the snapshot is self-contained.
    staging.remove(TEMP)?;
    staging.remove("rollback.part-journal")?;
    let mut file = staging.create(TEMP)?;
    let temporary = staging.path(TEMP)?;
    if let Err(error) = copy_database(&db, &temporary) {
        drop(file);
        staging.remove(TEMP)?;
        staging.remove("rollback.part-journal")?;
        return Err(error);
    }
    file.sync_all()?;
    let sha256 = files::hash_file(&mut file)?;
    fs::rename(temporary, staging.path(BACKUP)?)?;
    staging.sync()?;
    Ok(worker::DatabaseSnapshot {
        database_id: database_id(&db),
        sha256,
    })
}

pub(super) struct VerifiedSnapshot {
    source: PathBuf,
    database: PathBuf,
}

pub(super) fn verified(
    path: &Path,
    staging: &Directory,
    snapshot: &worker::DatabaseSnapshot,
) -> Result<VerifiedSnapshot> {
    let db = database(path, staging)?;
    let source = staging.path(BACKUP)?;
    if database_id(&db) != snapshot.database_id
        || files::hash_file(&mut files::open_regular(&source)?)? != snapshot.sha256
    {
        return Err(UpdateError::Integrity(
            "не совпадает база или контрольная сумма снимка SQLite",
        ));
    }
    Ok(VerifiedSnapshot {
        source,
        database: db,
    })
}

impl VerifiedSnapshot {
    pub(super) fn restore(self) -> Result<()> {
        // SQLite commits the restore atomically, including for WAL destinations.
        // The durable source remains available for another attempt after power loss.
        copy_database(&self.source, &self.database)?;
        files::sync_directory(self.database.parent().ok_or(UpdateError::Worker)?)
    }
}
