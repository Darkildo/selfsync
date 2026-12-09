// Типы событий и действий ядра — зеркало crates/selfsync-core/src/engine/types.rs.
// Ядро отдаёт и принимает их как обычные объекты (serde → JS), байты — Uint8Array.

export interface EngineConfig {
  deviceName?: string;
  /** `plugin/<версия>`: сервер показывает в списке устройств. */
  client?: string;
  excludes?: string[];
  hardExcludes?: string[];
  /** Не сливать построчно: при расхождении побеждает более поздняя версия. */
  noMerge?: string[];
  caseInsensitive?: boolean;
  /** Какие имена может хранить ФС устройства: записи с другими не скачиваются. */
  nameRules?: NameRules;
  debounceMs?: number;
  pollActiveMs?: number;
  pollIdleMaxMs?: number;
  useWait?: boolean;
  fullScanMs?: number;
  /** Возврат на экран запускает полный обход, только если прошлый был не ближе (мс); 0 — всегда. */
  visibleScanMinMs?: number;
  maxFileSize?: number;
  /** Не скачивать серверные файлы больше (байт), если их здесь нет; 0 — без лимита. */
  maxDownloadSize?: number;
  baseCacheBytes?: number;
  tzOffsetMin?: number;
  /** Без ключа vault'а ничего не отправлять; включение шифрования — до первой отправки. */
  requireEncryption?: boolean;
  /**
   * Предупреждать «сервер старее плагина», если минорная версия протокола сервера
   * меньше этой; `null` — не предупреждать (надстройка со своим сервером). Не задано —
   * минорная версия самого ядра.
   */
  serverMinorWarn?: number | null;
}

export type NameRules = "any" | "fat" | "windows";

export interface FileMeta {
  path: string;
  size: number;
  mtime: number;
  dir: boolean;
  /** Символическая ссылка — сам путь или папка на пути к нему: не синхронизируется
   *  (может вести за пределы vault'а). */
  link?: boolean;
  /** Время изменения inode (мс), только на десктопе: правка того же размера с
   *  восстановленным mtime видна по нему. Нет — неизвестно. */
  ctime?: number;
  /** Файл есть в листинге, а метаданные прочитать не удалось: ядро не наблюдает
   *  его и не считает удалённым до следующего обхода. */
  unreadable?: boolean;
}

export type Expect = { kind: "any" } | { kind: "absent" } | { kind: "stat"; size: number; mtime: number };

export interface HttpRequest {
  method: string;
  path: string;
  headers: [string, string][];
  body: Uint8Array;
  auth: boolean;
  timeoutMs: number;
}

export type SyncState = "idle" | "syncing" | "offline" | "error" | "needPassword" | "blocked";

export interface SyncStatus {
  state: SyncState;
  reason?: string | null;
  pending: number;
  done: number;
  total: number;
  lastSync: number;
  conflicts: number;
  encrypted: boolean;
  /** При `reason === "rate_limited"`: раньше этого момента (мс) запросов не будет. */
  retryAt: number;
  /** Устройство только для чтения: `pending` правок на сервер не уйдут. */
  readOnly: boolean;
  /** У записи ключа есть фраза восстановления. */
  recovery: boolean;
  /** Минорная версия протокола сервера (0 — сервер 0.1.x); `null` — ещё не отвечал. */
  serverMinor?: number | null;
  /** Состояние хранилища на сервере по последнему `selfsync verify`. */
  storage?: StorageHealth;
  /** Квота vault'а на сервере и файлы, которые ждут места. */
  quota?: QuotaStatus;
}

export interface QuotaStatus {
  /** Занято на сервере: текущие версии, история и корзина. */
  used: number;
  /** Предупреждение; 0 — без порога. */
  soft: number;
  /** Новые файлы не принимаются; 0 — без порога. */
  hard: number;
  /** Файлы, которые ждут места на сервере. */
  held: number;
}

export interface StorageHealth {
  /** Когда сервер последний раз проверял vault, мс; 0 — не проверял или сервер старее 0.4.0. */
  verifiedAt: number;
  /** Повреждено на сервере; ждут копии с устройств. */
  damaged: number;
  /** Повреждение, которое исправит только админ сервера. */
  serverProblem: boolean;
}

export type LogLevel = "debug" | "info" | "warn" | "error";

export type Notice =
  | { kind: "conflict"; id: number; path: string; copy: string }
  | { kind: "localCopySaved"; path: string; copy: string }
  | { kind: "restoredEdited"; path: string }
  | { kind: "restoredRemote"; path: string }
  | { kind: "followedRename"; from: string; to: string }
  | { kind: "rejected"; path: string; code: string }
  | { kind: "caseCollision"; path: string; existing: string }
  | { kind: "tooLarge"; path: string; size: number }
  | { kind: "skipped"; count: number }
  | { kind: "synced"; pulled: string[]; pushed: string[] }
  | { kind: "recoveryPhrase"; words: string[] }
  | { kind: "readOnly"; pending: number }
  | { kind: "storageDamaged"; damaged: number; serverProblem: boolean }
  | { kind: "quotaFull"; held: number }
  | { kind: "quotaSoft"; used: number; soft: number }
  | { kind: "unsupportedName"; path: string }
  | { kind: "nonPortableName"; path: string }
  | { kind: "wrongPassword" }
  | { kind: "needPassword" }
  | { kind: "encryptionStarted" }
  | { kind: "rekeyStarted" }
  | { kind: "rekeyDone" }
  | { kind: "migrationProgress"; done: number; total: number }
  | { kind: "encryptionEnabled" }
  | { kind: "passwordChanged" }
  | { kind: "unauthorized" }
  | { kind: "protocolUnsupported"; supported: number }
  | { kind: "serverRewound" }
  | { kind: "indexReset" }
  | { kind: "encryptionMismatch" }
  /** Полный обход не нашёл `count` из `total` файлов: синк остановлен, удаления не
   *  отправлены — до возврата файлов и «Синхронизировать» или `allowDeletes`. */
  | { kind: "massDelete"; count: number; total: number }
  /** Сервер велел убрать в корзину много файлов разом: синк остановлен до
   *  `allowDeletes` (страховка от сбойного или взломанного сервера). */
  | { kind: "remoteMassDelete"; count: number; total: number }
  /** Настройки (`noMerge`) изменены здесь и на другом устройстве: оставлена версия
   *  с более поздней mtime, без копий. `keptLocal` — своя (серверная в истории
   *  версий), `keptRemote` — серверная (своя в корзине). Одно на цикл синка. */
  | { kind: "settingsOverwritten"; keptLocal: string[]; keptRemote: string[] }
  /** Найдены символические ссылки: они и всё под ними не синхронизируются. */
  | { kind: "linksSkipped"; paths: string[] }
  /** Сервер отдал подменённые записи (подпись не сходится, старая версия под видом
   *  новой): они не применены. `paths` пуст — подменена запись ключа, синк
   *  остановлен. Протокол 1.6. */
  | { kind: "tampered"; paths: string[] }
  | { kind: "error"; code: string; message: string };

export interface ConflictRecord {
  id: number;
  path: string;
  copy: string;
  at: number;
}

export interface DeletedView {
  path: string;
  deletedAt: number;
  expiresAt: number;
  size: number;
  device: number;
  /** seq tombstone'а: передаётся в `purgeDeleted.seqs`. */
  seq: number;
}

export interface RevisionView {
  rev: number;
  size: number;
  mtime: number;
  seq: number;
  device: number;
  deleted: boolean;
  renamedFrom?: string | null;
}

export interface DeviceView {
  id: number;
  name: string;
  createdAt: number;
  lastSeen: number;
  revoked: boolean;
  current: boolean;
  readOnly: boolean;
  /** Клиент устройства (`plugin/0.3.0`); пусто — неизвестен (старее 0.3.0). */
  client?: string;
}

/** Шаг передачи ключа по коду: `confirm` — цифры готовы, `done` — ключ
 *  передан/получен. `qr` у источника — ключ нового устройства подтверждён QR
 *  (сверять цифры не обязательно, согласие нужно); у нового — обязательство
 *  сверено по `h` (без этого ключ примется только после сверки цифр здесь). */
export interface HandoffView {
  type: "handoff";
  /** У источника: `sent` — обёртку пытались отправить, подтверждение потерялось,
   *  а обмена уже нет: ключ мог быть отправлен, проверить там; `rejected` —
   *  ключ нового устройства не совпал с QR, ключ не передан. */
  step: "waiting" | "confirm" | "done" | "sent" | "rejected";
  name: string;
  sas?: string | null;
  qr?: boolean;
  /** Сервер сейчас недоступен: шаг прежний, обмен не брошен, опрос — реже. */
  offline?: boolean;
  /** У источника: id подключившегося устройства (0 — ещё нет) — для отзыва. */
  device?: number;
}

export type UiResult =
  | { type: "ok" }
  | { type: "error"; code: string; message: string; retryAfter?: number }
  | { type: "deleted"; items: DeletedView[] }
  | { type: "history"; revisions: RevisionView[] }
  | { type: "devices"; vault: string; devices: DeviceView[] }
  | { type: "join"; code: string; url: string; expiresAt: number; secret?: string | null; check?: string | null }
  | { type: "token"; token: string; vault: string; deviceId: number; deviceName: string; handoff?: Uint8Array | null }
  | HandoffView
  | { type: "retention"; days: number }
  | {
      type: "stats";
      seq: number;
      files: number;
      folders: number;
      deleted: number;
      liveBytes: number;
      storedBytes: number;
      devices: number;
    }
  | { type: "conflicts"; items: ConflictRecord[] }
  | { type: "skipped"; files: { path: string; size: number }[] }
  | { type: "removed"; removed: number; kept: number }
  | { type: "strength"; bits: number }
  | { type: "restored"; count: number }
  | { type: "diagnosis"; checks: DiagCheck[] }
  | { type: "recoveryPhrase"; words: string[] };

/** Шаг проверки соединения (`diagnose`). */
export interface DiagCheck {
  step: "server" | "proxy" | "version" | "clock" | "token" | "body" | "longpoll";
  level: "ok" | "warn" | "fail" | "skip";
  code: string;
  detail: string;
}

export type UiCommand =
  | { type: "listDeleted" }
  | { type: "restoreDeleted"; paths: string[] }
  /** `seqs` — пусто или seq каждого показанного tombstone'а (`DeletedView.seq`):
   *  путь, восстановленный или удалённый заново после показа, сервер 1.5+ не тронет. */
  | { type: "purgeDeleted"; paths: string[]; seqs?: number[] }
  | { type: "history"; path: string }
  | { type: "restoreRevision"; path: string; rev: number }
  | { type: "purgeHistory"; path: string; beforeRev: number }
  | { type: "devices" }
  | { type: "revokeDevice"; id: number }
  | { type: "createJoin"; name: string; readOnly?: boolean; handoff?: boolean }
  | { type: "joinHandoff"; code: string; confirm?: string | null }
  | { type: "cancelHandoff"; code: string }
  | { type: "redeem"; code: string; name: string }
  | { type: "receiveKey"; commit: Uint8Array; linkSecret?: string | null; check?: string | null }
  | { type: "receivePoll"; confirm?: string | null }
  | { type: "cancelReceive" }
  | { type: "getRetention" }
  | { type: "setRetention"; days: number }
  | { type: "stats" }
  | { type: "conflicts" }
  | { type: "passwordStrength"; password: string }
  | { type: "createRecovery"; password: string }
  | { type: "removeRecovery"; password: string }
  | { type: "recover"; phrase: string; newPassword: string; remember: boolean }
  | { type: "rekey"; password: string; remember?: boolean }
  | { type: "diagnose" }
  | { type: "skipped" }
  | { type: "download"; path: string }
  | { type: "removeLocal"; path: string }
  | { type: "allowDeletes" }
  /** Ближайший полный обход хэширует все файлы, не доверяя размеру и mtime. */
  | { type: "verifyContent" };

export type ConflictChoice = "keepBoth" | "keepMine" | "keepServer";

export type IoResult =
  | { type: "http"; status: number; headers: [string, string][]; body: Uint8Array }
  | { type: "listing"; files: FileMeta[] }
  | { type: "stat"; meta: FileMeta | null }
  | { type: "data"; data: Uint8Array }
  | { type: "done" }
  | { type: "notFound" }
  | { type: "precondition" }
  /** Записано, но заменённый файл изменили после проверки условия: его версия — в `aside`. */
  | { type: "displaced"; meta: FileMeta; aside: string }
  | { type: "failed"; message: string };

export type Action =
  | { type: "http"; id: number; req: HttpRequest }
  | { type: "list"; id: number }
  | { type: "stat"; id: number; path: string }
  | { type: "read"; id: number; path: string; offset: number; len?: number | null }
  | { type: "write"; id: number; path: string; data: Uint8Array; expect: Expect }
  | { type: "writeTemp"; id: number; temp: string; offset: number; data: Uint8Array }
  | { type: "readTemp"; id: number; temp: string; offset: number; len: number }
  | { type: "commitTemp"; id: number; temp: string; path: string; expect: Expect }
  | { type: "deleteTemp"; id: number; temp: string }
  | { type: "trash"; id: number; path: string; expect: Expect }
  | { type: "delete"; id: number; path: string; expect: Expect }
  | { type: "rename"; id: number; from: string; to: string }
  | { type: "mkdir"; id: number; path: string }
  | { type: "rmdir"; id: number; path: string }
  | { type: "saveIndex"; id: number; data: Uint8Array }
  | { type: "cacheRead"; id: number; key: string }
  | { type: "cacheWrite"; id: number; key: string; data: Uint8Array }
  | { type: "cacheDelete"; id: number; key: string }
  | { type: "wake"; at: number }
  | { type: "status"; status: SyncStatus }
  | { type: "notify"; notice: Notice }
  | { type: "log"; level: LogLevel; message: string }
  | { type: "rememberKey"; key: Uint8Array }
  | { type: "forgetKey" }
  | { type: "uiResult"; req: number; result: UiResult };

/** Действия, на которые ядро ждёт ответ (`done`). */
export type IoAction = Extract<Action, { id: number }>;

export type EngineEvent =
  | { type: "start"; key?: Uint8Array | null }
  | { type: "useKey"; key: Uint8Array }
  | { type: "tick" }
  | { type: "syncNow" }
  | { type: "changed"; path: string }
  | { type: "deleted"; path: string }
  | { type: "renamed"; from: string; to: string }
  | { type: "visible" }
  | { type: "hidden" }
  | { type: "done"; id: number; result: IoResult }
  | { type: "password"; password: string; remember: boolean }
  | { type: "enableEncryption"; password: string; remember: boolean; recovery?: boolean }
  | { type: "changePassword"; old: string; new: string }
  | { type: "resolve"; id: number; choice: ConflictChoice }
  | { type: "command"; req: number; command: UiCommand }
  | { type: "configure"; config: EngineConfig };
