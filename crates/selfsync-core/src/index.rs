//! Локальный индекс клиента (раздел 8.2): на каждый путь — база (ревизия на сервере,
//! от которой сделана локальная версия) и последнее наблюдение локального файла.
//!
//! Хранится бинарным снимком (postcard) с версией формата и сохраняется после
//! каждого файла: процесс могут убить в любой момент.

use crate::{tr, trs};
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::hash::Hash;

/// Версия формата снимка. Старые версии читаются и поднимаются в [`Index::decode`].
pub const INDEX_FORMAT: u32 = 7;
const MAGIC: &[u8; 4] = b"NSI\0";

/// Режим vault'а с точки зрения клиента.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum VaultMode {
    #[default]
    Plain,
    Encrypted {
        key_version: u64,
    },
}

/// Наблюдение локального файла.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalObs {
    pub size: u64,
    pub mtime: i64,
    /// sha256 открытого текста.
    pub plain: Hash,
}

/// Незавершённая передача большого файла.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Transfer {
    /// Загрузка блоба на сервер.
    Upload {
        blob: Hash,
        upload_id: String,
        /// Открытый текст, из которого строится блоб (если файл изменится — заново).
        plain: Hash,
    },
    /// Скачивание в временный файл.
    Download {
        blob: Hash,
        temp: String,
        /// Смещение в блобе (на границе чанка).
        blob_offset: u64,
        /// Сколько открытого текста уже записано во временный файл.
        plain_offset: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FileState {
    pub folder: bool,
    /// Ревизия на сервере, от которой сделана локальная версия; 0 — неизвестна
    /// (новый файл или нужно сверить с сервером).
    pub base_rev: u64,
    /// Хэш блоба на сервере для `base_rev`.
    pub base_blob: Option<Hash>,
    /// Хэш открытого текста базы: без него 3-way merge невозможен.
    pub base_plain: Option<Hash>,
    /// Последнее наблюдение локального файла; `None` — файла локально нет.
    pub local: Option<LocalObs>,
    /// Путь на сервере, если файл переименован локально и переименование ещё не
    /// отправлено.
    pub server_path: Option<String>,
    /// Сервер отклонил эту версию (код отказа и хэш версии): не повторять, пока файл
    /// не изменится.
    pub rejected: Option<(String, Hash)>,
    pub transfer: Option<Transfer>,
    /// Put (или Mkdir) отправлен, а ответ не получен: файл, возможно, уже на сервере
    /// с этим содержимым (хэш открытого текста).
    pub pending_put: Option<Hash>,
}

impl FileState {
    /// Файл, возможно, существует на сервере.
    pub fn maybe_on_server(&self) -> bool {
        self.base_rev > 0 || self.base_plain.is_some() || self.pending_put.is_some()
    }

    /// Нужна ли отправка содержимого (Put).
    pub fn content_dirty(&self) -> bool {
        match (&self.local, self.folder) {
            (Some(l), false) => {
                if let Some((_, h)) = &self.rejected
                    && *h == l.plain
                {
                    return false;
                }
                match (self.base_rev, self.base_plain) {
                    // Новый файл.
                    (0, None) => true,
                    // Ревизия неизвестна (после сброса баз), но база известна: отправлять,
                    // только если файл изменён; иначе судьбу решит pull.
                    (_, base) => base != Some(l.plain),
                }
            }
            _ => false,
        }
    }

    /// Файл удалён локально, а на сервере ещё жив (или, после сброса баз, может
    /// быть жив — тогда ревизию уточнит конфликт).
    pub fn delete_pending(&self) -> bool {
        self.local.is_none()
            && (self.base_rev > 0
                || self.pending_put.is_some()
                || (!self.folder && self.base_plain.is_some()))
    }

    /// Локальная версия совпадает с базой (можно молча перезаписать серверной или
    /// удалить по tombstone'у).
    pub fn clean(&self) -> bool {
        match &self.local {
            Some(l) => self.base_plain == Some(l.plain) && self.server_path.is_none(),
            None => false,
        }
    }
}

/// Серверная запись, не скачанная из-за лимита размера на этом устройстве.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SkippedFile {
    pub seq: u64,
    pub size: u64,
    /// `pb::Entry` целиком (protobuf): скачать по запросу, не перечитывая журнал.
    pub entry: Vec<u8>,
}

/// Нерешённый конфликт, ожидающий выбора пользователя.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictRecord {
    pub id: u64,
    pub path: String,
    pub copy: String,
    pub at: i64,
}

/// Состояние миграции на шифрование (чекпоинт, чтобы продолжить после перезапуска).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MigrationState {
    pub key_version: u64,
    /// Открытые пути, уже перезалитые зашифрованными, и seq записи, которую перезалили.
    pub done: BTreeMap<String, u64>,
    /// Наибольший seq перезалитой открытой записи.
    pub max_seq: u64,
    /// Перезаливка закончена, остались purge и снятие маркера.
    pub uploaded: bool,
    /// Доводим чужую брошенную миграцию: зашифрованные записи могут быть правками
    /// пользователей, сделанными уже после перехода на шифрование.
    pub takeover: bool,
    /// Смена ключа: поколение, в которое перешифровываем (0 — включение шифрования).
    pub to_epoch: u32,
}

/// `MigrationState` форматов 1 и 2 (без `to_epoch`).
#[derive(Deserialize)]
struct MigrationStateV2 {
    key_version: u64,
    done: BTreeMap<String, u64>,
    max_seq: u64,
    uploaded: bool,
    takeover: bool,
}

impl From<MigrationStateV2> for MigrationState {
    fn from(m: MigrationStateV2) -> MigrationState {
        MigrationState {
            key_version: m.key_version,
            done: m.done,
            max_seq: m.max_seq,
            uploaded: m.uploaded,
            takeover: m.takeover,
            to_epoch: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Index {
    pub format: u32,
    pub last_seq: u64,
    /// Полный индекс построен хотя бы раз (до этого tombstone'ы не применяются).
    pub initial_done: bool,
    pub mode: VaultMode,
    pub files: BTreeMap<String, FileState>,
    pub conflicts: Vec<ConflictRecord>,
    pub next_conflict_id: u64,
    pub migration: Option<MigrationState>,
    /// Кэш базовых версий: (хэш открытого текста, размер), от старых к новым.
    pub cache: Vec<(Hash, u64)>,
    /// Базы сброшены: до конца полной сверки неизменённые файлы и папки не
    /// отправляются (иначе удалённое на сервере воскресло бы).
    pub rebaselined: bool,
    /// Пути, увиденные в дельте с момента сброса баз.
    pub rebaseline_seen: std::collections::BTreeSet<String>,
    /// Сервер откатился (восстановлен из бэкапа): до конца полной сверки его
    /// tombstone'ы не применяются вовсе — они могут быть старше наших версий.
    pub rewound: bool,
    /// Правила исключений, с которыми построен индекс (формат 2). Сменились между
    /// запусками — ставшее исключённым забывается, ставшее включённым подтягивается
    /// повтором журнала. `None` — неизвестны (индекс формата 1).
    pub excludes: Option<Vec<String>>,
    /// Не скачанные из-за лимита размера (формат 3): путь → последняя запись.
    pub skipped: BTreeMap<String, SkippedFile>,
    /// Лимит размера скачивания, с которым построен индекс (0 — без лимита). Подняли
    /// — журнал перечитывается, чтобы скачать пропущенное.
    pub max_download: u64,
    /// Исключённые пути, локальный файл которых при забывании совпадал с сервером:
    /// его можно удалить, ничего не потеряв (освободить место).
    pub offloadable: BTreeMap<String, LocalObs>,
    /// Поколение ключа шифрования, с которым построен индекс (0 — первое; смена
    /// ключа создаёт новое).
    pub key_epoch: u32,
    /// Символические ссылки в vault'е (формат 4): они и всё под ними не
    /// синхронизируются, пока ссылка на месте. Хранятся между запусками: ссылка
    /// исчезла — журнал перечитывается, чтобы скачать пропущенное под ней.
    pub links: BTreeSet<String>,
    /// ctime файлов при последнем наблюдении (формат 5; `FileMeta::ctime`): правка
    /// того же размера с восстановленным mtime видна по смене ctime. Пути, которых
    /// здесь нет, сравниваются по размеру и mtime (ctime запоминается без
    /// перехэширования).
    pub ctimes: BTreeMap<String, i64>,
    /// Поколение базы сервера, с которой построен индекс (формат 6;
    /// `VaultState.generation`, протокол 1.5). Сменилось — база вернулась в прошлое и
    /// номера seq могли выдаваться заново: полная сверка. 0 — ещё неизвестно (старый
    /// сервер или индекс старого формата).
    pub server_generation: u64,
    /// Поколение ключа, с которого подписи записей обязательны (формат 7; запись
    /// ключа формата 4). 0 — не обязательны. Однажды увиденное не сбрасывается:
    /// запись ключа без подписей после этого — подделка сервера.
    pub tags_from: u32,
}

/// Формат 6: то же без `tags_from`.
#[derive(Deserialize)]
struct IndexV6 {
    format: u32,
    last_seq: u64,
    initial_done: bool,
    mode: VaultMode,
    files: BTreeMap<String, FileState>,
    conflicts: Vec<ConflictRecord>,
    next_conflict_id: u64,
    migration: Option<MigrationState>,
    cache: Vec<(Hash, u64)>,
    rebaselined: bool,
    rebaseline_seen: BTreeSet<String>,
    rewound: bool,
    excludes: Option<Vec<String>>,
    skipped: BTreeMap<String, SkippedFile>,
    max_download: u64,
    offloadable: BTreeMap<String, LocalObs>,
    key_epoch: u32,
    links: BTreeSet<String>,
    ctimes: BTreeMap<String, i64>,
    server_generation: u64,
}

impl From<IndexV6> for Index {
    fn from(v: IndexV6) -> Index {
        Index {
            format: v.format,
            last_seq: v.last_seq,
            initial_done: v.initial_done,
            mode: v.mode,
            files: v.files,
            conflicts: v.conflicts,
            next_conflict_id: v.next_conflict_id,
            migration: v.migration,
            cache: v.cache,
            rebaselined: v.rebaselined,
            rebaseline_seen: v.rebaseline_seen,
            rewound: v.rewound,
            excludes: v.excludes,
            skipped: v.skipped,
            max_download: v.max_download,
            offloadable: v.offloadable,
            key_epoch: v.key_epoch,
            links: v.links,
            ctimes: v.ctimes,
            server_generation: v.server_generation,
            tags_from: 0,
        }
    }
}

/// Формат 5: то же без `server_generation`.
#[derive(Deserialize)]
struct IndexV5 {
    format: u32,
    last_seq: u64,
    initial_done: bool,
    mode: VaultMode,
    files: BTreeMap<String, FileState>,
    conflicts: Vec<ConflictRecord>,
    next_conflict_id: u64,
    migration: Option<MigrationState>,
    cache: Vec<(Hash, u64)>,
    rebaselined: bool,
    rebaseline_seen: BTreeSet<String>,
    rewound: bool,
    excludes: Option<Vec<String>>,
    skipped: BTreeMap<String, SkippedFile>,
    max_download: u64,
    offloadable: BTreeMap<String, LocalObs>,
    key_epoch: u32,
    links: BTreeSet<String>,
    ctimes: BTreeMap<String, i64>,
}

impl From<IndexV5> for Index {
    fn from(v: IndexV5) -> Index {
        Index {
            format: v.format,
            last_seq: v.last_seq,
            initial_done: v.initial_done,
            mode: v.mode,
            files: v.files,
            conflicts: v.conflicts,
            next_conflict_id: v.next_conflict_id,
            migration: v.migration,
            cache: v.cache,
            rebaselined: v.rebaselined,
            rebaseline_seen: v.rebaseline_seen,
            rewound: v.rewound,
            excludes: v.excludes,
            skipped: v.skipped,
            max_download: v.max_download,
            offloadable: v.offloadable,
            key_epoch: v.key_epoch,
            links: v.links,
            ctimes: v.ctimes,
            server_generation: 0,
            tags_from: 0,
        }
    }
}

/// Формат 4: то же без `ctimes`.
#[derive(Deserialize)]
struct IndexV4 {
    format: u32,
    last_seq: u64,
    initial_done: bool,
    mode: VaultMode,
    files: BTreeMap<String, FileState>,
    conflicts: Vec<ConflictRecord>,
    next_conflict_id: u64,
    migration: Option<MigrationState>,
    cache: Vec<(Hash, u64)>,
    rebaselined: bool,
    rebaseline_seen: BTreeSet<String>,
    rewound: bool,
    excludes: Option<Vec<String>>,
    skipped: BTreeMap<String, SkippedFile>,
    max_download: u64,
    offloadable: BTreeMap<String, LocalObs>,
    key_epoch: u32,
    links: BTreeSet<String>,
}

impl From<IndexV4> for Index {
    fn from(v: IndexV4) -> Index {
        Index {
            format: v.format,
            last_seq: v.last_seq,
            initial_done: v.initial_done,
            mode: v.mode,
            files: v.files,
            conflicts: v.conflicts,
            next_conflict_id: v.next_conflict_id,
            migration: v.migration,
            cache: v.cache,
            rebaselined: v.rebaselined,
            rebaseline_seen: v.rebaseline_seen,
            rewound: v.rewound,
            excludes: v.excludes,
            skipped: v.skipped,
            max_download: v.max_download,
            offloadable: v.offloadable,
            key_epoch: v.key_epoch,
            links: v.links,
            ctimes: BTreeMap::new(),
            server_generation: 0,
            tags_from: 0,
        }
    }
}

/// Формат 3: то же без `links`.
#[derive(Deserialize)]
struct IndexV3 {
    format: u32,
    last_seq: u64,
    initial_done: bool,
    mode: VaultMode,
    files: BTreeMap<String, FileState>,
    conflicts: Vec<ConflictRecord>,
    next_conflict_id: u64,
    migration: Option<MigrationState>,
    cache: Vec<(Hash, u64)>,
    rebaselined: bool,
    rebaseline_seen: BTreeSet<String>,
    rewound: bool,
    excludes: Option<Vec<String>>,
    skipped: BTreeMap<String, SkippedFile>,
    max_download: u64,
    offloadable: BTreeMap<String, LocalObs>,
    key_epoch: u32,
}

impl From<IndexV3> for Index {
    fn from(v: IndexV3) -> Index {
        Index {
            format: v.format,
            last_seq: v.last_seq,
            initial_done: v.initial_done,
            mode: v.mode,
            files: v.files,
            conflicts: v.conflicts,
            next_conflict_id: v.next_conflict_id,
            migration: v.migration,
            cache: v.cache,
            rebaselined: v.rebaselined,
            rebaseline_seen: v.rebaseline_seen,
            rewound: v.rewound,
            excludes: v.excludes,
            skipped: v.skipped,
            max_download: v.max_download,
            offloadable: v.offloadable,
            key_epoch: v.key_epoch,
            links: BTreeSet::new(),
            ctimes: BTreeMap::new(),
            server_generation: 0,
            tags_from: 0,
        }
    }
}

/// Формат 2: то же без полей формата 3.
#[derive(Deserialize)]
struct IndexV2 {
    format: u32,
    last_seq: u64,
    initial_done: bool,
    mode: VaultMode,
    files: BTreeMap<String, FileState>,
    conflicts: Vec<ConflictRecord>,
    next_conflict_id: u64,
    migration: Option<MigrationStateV2>,
    cache: Vec<(Hash, u64)>,
    rebaselined: bool,
    rebaseline_seen: std::collections::BTreeSet<String>,
    rewound: bool,
    excludes: Option<Vec<String>>,
}

impl From<IndexV2> for Index {
    fn from(v: IndexV2) -> Index {
        Index {
            format: v.format,
            last_seq: v.last_seq,
            initial_done: v.initial_done,
            mode: v.mode,
            files: v.files,
            conflicts: v.conflicts,
            next_conflict_id: v.next_conflict_id,
            migration: v.migration.map(MigrationState::from),
            cache: v.cache,
            rebaselined: v.rebaselined,
            rebaseline_seen: v.rebaseline_seen,
            rewound: v.rewound,
            excludes: v.excludes,
            ..Index::default()
        }
    }
}

/// Формат 1: то же без `excludes` (postcard не знает необязательных полей).
#[derive(Deserialize)]
struct IndexV1 {
    format: u32,
    last_seq: u64,
    initial_done: bool,
    mode: VaultMode,
    files: BTreeMap<String, FileState>,
    conflicts: Vec<ConflictRecord>,
    next_conflict_id: u64,
    migration: Option<MigrationStateV2>,
    cache: Vec<(Hash, u64)>,
    rebaselined: bool,
    rebaseline_seen: std::collections::BTreeSet<String>,
    rewound: bool,
}

impl From<IndexV1> for Index {
    fn from(v: IndexV1) -> Index {
        Index {
            format: v.format,
            last_seq: v.last_seq,
            initial_done: v.initial_done,
            mode: v.mode,
            files: v.files,
            conflicts: v.conflicts,
            next_conflict_id: v.next_conflict_id,
            migration: v.migration.map(MigrationState::from),
            cache: v.cache,
            rebaselined: v.rebaselined,
            rebaseline_seen: v.rebaseline_seen,
            rewound: v.rewound,
            excludes: None,
            ..Index::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IndexError {
    #[error("{}", trs!("not a selfsync index snapshot", "не снимок индекса selfsync"))]
    BadMagic,
    #[error("{}", tr!("index snapshot from a newer version ({})", "снимок индекса из более новой версии ({})", .0))]
    TooNew(u32),
    #[error("{}", trs!("damaged index snapshot", "снимок индекса повреждён"))]
    Corrupt,
}

impl Index {
    pub fn new() -> Index {
        Index {
            format: INDEX_FORMAT,
            ..Default::default()
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&INDEX_FORMAT.to_le_bytes());
        // postcard не отказывает на сериализации этих типов.
        out.extend(postcard::to_allocvec(self).unwrap_or_default());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Index, IndexError> {
        if bytes.len() < 8 || &bytes[..4] != MAGIC {
            return Err(IndexError::BadMagic);
        }
        let format = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        match format {
            INDEX_FORMAT => {
                let mut idx: Index =
                    postcard::from_bytes(&bytes[8..]).map_err(|_| IndexError::Corrupt)?;
                idx.format = INDEX_FORMAT;
                Ok(idx)
            }
            6 => {
                let v6: IndexV6 =
                    postcard::from_bytes(&bytes[8..]).map_err(|_| IndexError::Corrupt)?;
                let mut idx = Index::from(v6);
                idx.format = INDEX_FORMAT;
                Ok(idx)
            }
            5 => {
                let v5: IndexV5 =
                    postcard::from_bytes(&bytes[8..]).map_err(|_| IndexError::Corrupt)?;
                let mut idx = Index::from(v5);
                idx.format = INDEX_FORMAT;
                Ok(idx)
            }
            4 => {
                let v4: IndexV4 =
                    postcard::from_bytes(&bytes[8..]).map_err(|_| IndexError::Corrupt)?;
                let mut idx = Index::from(v4);
                idx.format = INDEX_FORMAT;
                Ok(idx)
            }
            3 => {
                let v3: IndexV3 =
                    postcard::from_bytes(&bytes[8..]).map_err(|_| IndexError::Corrupt)?;
                let mut idx = Index::from(v3);
                idx.format = INDEX_FORMAT;
                Ok(idx)
            }
            2 => {
                let v2: IndexV2 =
                    postcard::from_bytes(&bytes[8..]).map_err(|_| IndexError::Corrupt)?;
                let mut idx = Index::from(v2);
                idx.format = INDEX_FORMAT;
                Ok(idx)
            }
            1 => {
                let v1: IndexV1 =
                    postcard::from_bytes(&bytes[8..]).map_err(|_| IndexError::Corrupt)?;
                let mut idx = Index::from(v1);
                idx.format = INDEX_FORMAT;
                Ok(idx)
            }
            f if f > INDEX_FORMAT => Err(IndexError::TooNew(f)),
            _ => Err(IndexError::Corrupt),
        }
    }

    /// Все пути, которые нужно отправить на сервер.
    pub fn pending_count(&self) -> usize {
        self.files
            .values()
            .filter(|f| {
                f.content_dirty()
                    || f.delete_pending()
                    || f.server_path.is_some()
                    || (f.folder && f.base_rev == 0 && f.local.is_some())
            })
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Образец, в котором заполнено каждое поле формата.
    fn sample() -> Index {
        let mut i = Index::new();
        i.last_seq = 42;
        i.initial_done = true;
        i.mode = VaultMode::Encrypted { key_version: 3 };
        i.files.insert(
            "a.md".into(),
            FileState {
                base_rev: 2,
                base_blob: Some(Hash::of(b"blob")),
                base_plain: Some(Hash::of(b"plain")),
                local: Some(LocalObs {
                    size: 5,
                    mtime: 10,
                    plain: Hash::of(b"plain"),
                }),
                transfer: Some(Transfer::Download {
                    blob: Hash::of(b"b"),
                    temp: "t".into(),
                    blob_offset: 1,
                    plain_offset: 2,
                }),
                ..Default::default()
            },
        );
        i.files.insert(
            "dir/b.png".into(),
            FileState {
                server_path: Some("old/b.png".into()),
                rejected: Some(("too_large".into(), Hash::of(b"r"))),
                transfer: Some(Transfer::Upload {
                    blob: Hash::of(b"u"),
                    upload_id: "up-1".into(),
                    plain: Hash::of(b"p"),
                }),
                pending_put: Some(Hash::of(b"pp")),
                ..Default::default()
            },
        );
        i.files.insert(
            "dir".into(),
            FileState {
                folder: true,
                base_rev: 7,
                ..Default::default()
            },
        );
        i.conflicts.push(ConflictRecord {
            id: 1,
            path: "a.md".into(),
            copy: "a (conflict 2026-10-09 14-30 dev).md".into(),
            at: 1_791_556_200_000,
        });
        i.next_conflict_id = 1;
        i.migration = Some(MigrationState {
            key_version: 3,
            done: [("a.md".to_owned(), 5)].into(),
            max_seq: 5,
            uploaded: true,
            takeover: true,
            to_epoch: 2,
        });
        i.cache = vec![(Hash::of(b"plain"), 5)];
        i.rebaselined = true;
        i.rebaseline_seen = ["a.md".to_owned()].into();
        i.rewound = true;
        i.excludes = Some(vec![".obsidian/".into(), "!.obsidian/hotkeys.json".into()]);
        i.skipped.insert(
            "big.mp4".into(),
            SkippedFile {
                seq: 9,
                size: 700_000_000,
                entry: vec![8, 9],
            },
        );
        i.max_download = 50_000_000;
        i.offloadable.insert(
            "att/x.png".into(),
            LocalObs {
                size: 3,
                mtime: 4,
                plain: Hash::of(b"x"),
            },
        );
        i.key_epoch = 2;
        i.links = ["linked".to_owned(), "notes/leaf.md".to_owned()].into();
        i.ctimes = [("a.md".to_owned(), 1_791_556_200_123)].into();
        i.server_generation = 0x1234_5678_9abc_def0;
        i.tags_from = 3;
        i
    }

    /// `sample()` без полей формата 7.
    fn sample_v6() -> Index {
        Index {
            tags_from: 0,
            ..sample()
        }
    }

    /// `sample()` без полей формата 6.
    fn sample_v5() -> Index {
        Index {
            server_generation: 0,
            ..sample_v6()
        }
    }

    /// `sample()` без полей формата 5.
    fn sample_v4() -> Index {
        Index {
            ctimes: BTreeMap::new(),
            ..sample_v5()
        }
    }

    /// `sample()` без полей формата 4.
    fn sample_v3() -> Index {
        Index {
            links: BTreeSet::new(),
            ..sample_v4()
        }
    }

    /// `sample()` без полей формата 3.
    fn sample_v2() -> Index {
        let mut i = Index {
            skipped: BTreeMap::new(),
            max_download: 0,
            offloadable: BTreeMap::new(),
            key_epoch: 0,
            ..sample_v3()
        };
        if let Some(m) = i.migration.as_mut() {
            m.to_epoch = 0;
        }
        i
    }

    const FIXTURE_V1: &[u8] = include_bytes!("../tests/fixtures/index-v1.bin");
    const FIXTURE_V2: &[u8] = include_bytes!("../tests/fixtures/index-v2.bin");
    const FIXTURE_V3: &[u8] = include_bytes!("../tests/fixtures/index-v3.bin");
    const FIXTURE_V4: &[u8] = include_bytes!("../tests/fixtures/index-v4.bin");
    const FIXTURE_V5: &[u8] = include_bytes!("../tests/fixtures/index-v5.bin");
    const FIXTURE_V6: &[u8] = include_bytes!("../tests/fixtures/index-v6.bin");
    const FIXTURE_V7: &[u8] = include_bytes!("../tests/fixtures/index-v7.bin");

    /// Замороженный снимок формата v1 читается и после смены формата.
    #[test]
    fn format_v1_fixture_still_reads() {
        assert_eq!(&FIXTURE_V1[..8], b"NSI\0\x01\x00\x00\x00");
        let mut expected = sample_v2();
        expected.excludes = None;
        assert_eq!(Index::decode(FIXTURE_V1).unwrap(), expected);
    }

    /// Замороженный снимок формата v2 читается и после смены формата.
    #[test]
    fn format_v2_fixture_still_reads() {
        assert_eq!(&FIXTURE_V2[..8], b"NSI\0\x02\x00\x00\x00");
        assert_eq!(Index::decode(FIXTURE_V2).unwrap(), sample_v2());
    }

    /// Замороженный снимок формата v3 читается и после смены формата.
    #[test]
    fn format_v3_fixture_still_reads() {
        assert_eq!(&FIXTURE_V3[..8], b"NSI\0\x03\x00\x00\x00");
        assert_eq!(Index::decode(FIXTURE_V3).unwrap(), sample_v3());
    }

    /// Замороженный снимок формата v4 читается и после смены формата.
    #[test]
    fn format_v4_fixture_still_reads() {
        assert_eq!(&FIXTURE_V4[..8], b"NSI\0\x04\x00\x00\x00");
        assert_eq!(Index::decode(FIXTURE_V4).unwrap(), sample_v4());
    }

    /// Замороженный снимок формата v5 читается и после смены формата.
    #[test]
    fn format_v5_fixture_still_reads() {
        assert_eq!(&FIXTURE_V5[..8], b"NSI\0\x05\x00\x00\x00");
        assert_eq!(Index::decode(FIXTURE_V5).unwrap(), sample_v5());
    }

    /// Замороженный снимок формата v6 читается и после смены формата.
    #[test]
    fn format_v6_fixture_still_reads() {
        assert_eq!(&FIXTURE_V6[..8], b"NSI\0\x06\x00\x00\x00");
        assert_eq!(Index::decode(FIXTURE_V6).unwrap(), sample_v6());
    }

    /// Замороженный снимок формата v7. Если тест упал, формат индекса изменился
    /// несовместимо: поднимите INDEX_FORMAT и научите decode читать v7, а эталон
    /// не перезаписывайте. (Новый эталон: SELFSYNC_WRITE_FIXTURES=1.)
    #[test]
    fn format_v7_fixture() {
        if std::env::var_os("SELFSYNC_WRITE_FIXTURES").is_some() {
            std::fs::write(
                concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/index-v7.bin"),
                sample().encode(),
            )
            .unwrap();
            return;
        }
        assert_eq!(&FIXTURE_V7[..8], b"NSI\0\x07\x00\x00\x00");
        assert_eq!(Index::decode(FIXTURE_V7).unwrap(), sample());
        assert_eq!(sample().encode(), FIXTURE_V7, "кодирование v7 изменилось");
    }

    #[test]
    fn roundtrip() {
        let i = sample();
        assert_eq!(Index::decode(&i.encode()).unwrap(), i);
    }

    #[test]
    fn rejects_garbage_and_future() {
        assert_eq!(Index::decode(b"xx").unwrap_err(), IndexError::BadMagic);
        let mut b = sample().encode();
        b[4] = 99;
        assert_eq!(Index::decode(&b).unwrap_err(), IndexError::TooNew(99));
        let mut c = sample().encode();
        c.truncate(12);
        assert_eq!(Index::decode(&c).unwrap_err(), IndexError::Corrupt);
    }

    #[test]
    fn dirtiness() {
        let mut f = FileState {
            base_rev: 1,
            base_plain: Some(Hash::of(b"a")),
            local: Some(LocalObs {
                size: 1,
                mtime: 0,
                plain: Hash::of(b"a"),
            }),
            ..Default::default()
        };
        assert!(f.clean());
        assert!(!f.content_dirty());
        f.local.as_mut().unwrap().plain = Hash::of(b"b");
        assert!(f.content_dirty());
        f.rejected = Some(("path_not_nfc".into(), Hash::of(b"b")));
        assert!(!f.content_dirty(), "отклонённая версия не повторяется");
        f.local = None;
        assert!(f.delete_pending());
    }
}
