// E2E: клиенты плагина (ядро в WASM + исполнитель на Node fs) против настоящего
// сервера. Obsidian не нужен: исполнитель и бэкенды — те же, что в плагине.

import assert from "node:assert/strict";
import * as fsp from "node:fs/promises";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";

import { buildRules, DEFAULT_CONFIG_SYNC } from "../src/configsync.ts";
import { NodeBackend } from "../src/io/node.ts";
import type { EngineConfig } from "../src/types.ts";
import { TestClient, TestServer } from "./harness.ts";

let server: TestServer;

before(async () => {
  server = await TestServer.start();
});

after(async () => {
  await server.stop();
});

async function pair(vault: string): Promise<[TestClient, TestClient]> {
  const a = await TestClient.create(server, { name: "a", token: server.token(vault, "a") });
  const b = await TestClient.create(server, { name: "b", token: server.token(vault, "b") });
  return [a, b];
}

describe("синк между двумя устройствами", () => {
  test("новый файл, правка, удаление", async () => {
    const [a, b] = await pair("basic");
    await a.write("notes/one.md", "# one\nfirst\n");
    await a.sync();
    await b.sync();
    assert.equal(await b.read("notes/one.md"), "# one\nfirst\n");

    // Ядро сообщает, что изменил цикл (уведомление synced).
    const synced = b.notices.filter((n) => n.kind === "synced");
    assert.ok(synced.some((n) => n.kind === "synced" && n.pulled.includes("notes/one.md")), JSON.stringify(synced));

    await b.write("notes/one.md", "# one\nfirst\nfrom b\n");
    await b.sync();
    await a.sync();
    assert.equal(await a.read("notes/one.md"), "# one\nfirst\nfrom b\n");

    await fsp.rm(join(a.vault, "notes/one.md"));
    await a.sync();
    await b.sync();
    assert.equal(await b.read("notes/one.md"), null, "удаление дошло");
    const trashed = await fsp.readdir(join(b.store, "trash"));
    assert.equal(trashed.length, 1, "удалённое ушло в корзину, а не стёрто");
    await a.stop();
    await b.stop();
  });

  test("правки в разных местах сливаются, пересекающиеся — копией", async () => {
    const [a, b] = await pair("merge");
    await a.write("m.md", "1\n2\n3\n4\n5\n");
    await a.sync();
    await b.sync();
    await a.write("m.md", "1 a\n2\n3\n4\n5\n");
    await b.write("m.md", "1\n2\n3\n4\n5 b\n");
    await a.sync();
    await b.sync();
    await a.sync();
    assert.equal(await a.read("m.md"), "1 a\n2\n3\n4\n5 b\n");
    assert.equal(await b.read("m.md"), "1 a\n2\n3\n4\n5 b\n");

    await a.write("m.md", "1 a\n2\nthree from a\n4\n5 b\n");
    await b.write("m.md", "1 a\n2\nthree from b\n4\n5 b\n");
    await a.sync();
    await b.sync();
    await a.sync();
    const files = [...(await b.files()).keys()].sort();
    assert.equal(files.length, 2, `${files}`);
    const copy = files.find((f) => f.includes("conflict"));
    assert.ok(copy, `${files}`);
    assert.equal(await b.read(copy), "1 a\n2\nthree from b\n4\n5 b\n");
    assert.equal(b.notices.filter((n) => n.kind === "conflict").length, 1);
    await a.stop();
    await b.stop();
  });

  test("переименование и правка на другом устройстве", async () => {
    const [a, b] = await pair("rename");
    await a.write("old.md", "l1\nl2\nl3\n");
    await a.sync();
    await b.sync();
    await fsp.rename(join(a.vault, "old.md"), join(a.vault, "new.md"));
    a.runner.send({ type: "renamed", from: "old.md", to: "new.md" });
    await a.sync();
    await b.write("old.md", "l1\nl2\nl3\nfrom b\n");
    await b.sync();
    await a.sync();
    await b.sync();
    assert.equal(await a.read("new.md"), "l1\nl2\nl3\nfrom b\n");
    assert.equal(await b.read("new.md"), "l1\nl2\nl3\nfrom b\n");
    assert.equal(await b.read("old.md"), null);
    await a.stop();
    await b.stop();
  });

  test("большой файл идёт частями и докачивается после перезапуска", async () => {
    const [a, b] = await pair("big");
    const size = 20 * 1024 * 1024;
    const data = new Uint8Array(size);
    for (let i = 0; i < size; i++) data[i] = (i * 2654435761) >>> 24;
    await a.write("big.bin", data);
    await a.sync();
    // Скачивание обрывается перезапуском посреди передачи.
    b.runner.send({ type: "syncNow" });
    await new Promise((r) => setTimeout(r, 30));
    await b.restart();
    await b.sync();
    const got = await fsp.readFile(join(b.vault, "big.bin"));
    assert.equal(got.length, size);
    assert.ok(Buffer.from(data).equals(got), "содержимое совпадает");
    await a.stop();
    await b.stop();
  });
});

describe("подключение", () => {
  test("по одноразовому коду", async () => {
    const out = server.cli("link", "--vault", "join", "--name", "phone", "--url", server.url);
    const code = /Код для ручного ввода: (\S+)/.exec(out)?.[1];
    assert.ok(code, out);
    const fresh = await TestClient.create(server, { name: "phone" });
    const r = await fresh.runner.command({ type: "redeem", code, name: "phone" });
    assert.equal(r.type, "token");
    assert.ok(r.type === "token" && r.token.length > 20 && r.vault === "join");
    await fresh.stop();
  });

  test("лимит неверных кодов: 429 с временем ожидания", async () => {
    // Свой сервер: блокировка адреса 127.0.0.1 не должна задеть соседние тесты.
    const own = await TestServer.start();
    try {
      const fresh = await TestClient.create(own, { name: "guess" });
      for (let i = 0; i < 10; i++) {
        const r = await fresh.runner.command({ type: "redeem", code: "aaaaaaaaaaaaaaaa", name: "guess" });
        assert.ok(r.type === "error" && r.code === "code_invalid", JSON.stringify(r));
      }
      const r = await fresh.runner.command({ type: "redeem", code: "aaaaaaaaaaaaaaaa", name: "guess" });
      assert.ok(r.type === "error" && r.code === "rate_limited", JSON.stringify(r));
      const wait = r.type === "error" ? (r.retryAfter ?? 0) : 0;
      assert.ok(wait > 800 && wait <= 900, String(wait));
      await fresh.stop();
    } finally {
      await own.stop();
    }
  });

  test("по ссылке только для чтения", async () => {
    const out = server.cli("link", "--vault", "rojoin", "--name", "tablet", "--url", server.url, "--read-only");
    assert.match(out, /только для чтения/);
    const code = /Код для ручного ввода: (\S+)/.exec(out)?.[1];
    assert.ok(code, out);
    const writer = await TestClient.create(server, { name: "writer", token: server.token("rojoin", "writer") });
    await writer.write("shared.md", "from writer\n");
    await writer.sync();
    const fresh = await TestClient.create(server, { name: "tablet" });
    const r = await fresh.runner.command({ type: "redeem", code, name: "tablet" });
    assert.ok(r.type === "token");
    const tablet = await TestClient.create(server, { name: "tablet", token: r.token });
    await tablet.write("mine.md", "local\n");
    await tablet.sync();
    assert.equal(await tablet.read("shared.md"), "from writer\n");
    assert.equal(tablet.status?.readOnly, true);
    assert.equal(tablet.status?.pending, 1);
    assert.ok(tablet.notices.some((n) => n.kind === "readOnly" && n.pending === 1));
    await writer.sync();
    assert.ok(!(await writer.files()).has("mine.md"));
    const j = await tablet.runner.command({ type: "createJoin", name: "x" });
    assert.ok(j.type === "error" && j.code === "read_only", JSON.stringify(j));
    // устройство с записью выписывает ro-ссылки и видит пометку в списке
    const j2 = await writer.runner.command({ type: "createJoin", name: "y", readOnly: true });
    assert.equal(j2.type, "join");
    const d = await writer.runner.command({ type: "devices" });
    assert.ok(d.type === "devices" && d.devices.some((x) => x.name === "tablet" && x.readOnly));
    await fresh.stop();
    await tablet.stop();
    await writer.stop();
  });

  test("проверка соединения: настоящий сервер — всё в порядке", async () => {
    const [a, b] = await pair("diag");
    await b.stop();
    const r = await a.runner.command({ type: "diagnose" });
    assert.ok(r.type === "diagnosis", JSON.stringify(r));
    assert.deepEqual(
      r.checks.map((c) => `${c.step}:${c.code}`),
      ["server:ok", "proxy:ok", "version:ok", "clock:ok", "token:ok", "body:ok", "longpoll:off"],
    );
    await a.stop();
  });

  test("квота: старые версии стираются, без места файл ждёт и уходит потом", async () => {
    const [a, b] = await pair("quota");
    for (const v of ["v1\n", "v2\n", "v3\n"]) {
      await a.write("x.md", v);
      await a.sync();
    }
    const p = await a.runner.command({ type: "purgeHistory", path: "x.md", beforeRev: 3 });
    assert.deepEqual(p, { type: "restored", count: 2 });
    const h = await a.runner.command({ type: "history", path: "x.md" });
    assert.ok(h.type === "history" && h.revisions.length === 1, JSON.stringify(h));

    server.cli("vault", "quota", "--vault", "quota", "--soft", "1", "--hard", "1");
    await a.write("y.md", "no room\n");
    await a.sync();
    assert.equal(a.status?.quota?.held, 1, JSON.stringify(a.status));
    assert.equal(a.status?.quota?.hard, 1);
    assert.ok(a.notices.some((n) => n.kind === "quotaFull" && n.held === 1));
    assert.ok(a.notices.some((n) => n.kind === "quotaSoft"));
    await b.sync();
    assert.equal(await b.read("y.md"), null);

    server.cli("vault", "quota", "--vault", "quota", "--soft", "default", "--hard", "default");
    await a.sync();
    assert.equal(a.status?.quota?.held, 0);
    await b.sync();
    assert.equal(await b.read("y.md"), "no room\n");
    await a.stop();
    await b.stop();
  });

  test("повреждение хранилища видно в статусе и чинится с устройства", async () => {
    const [a, b] = await pair("storage");
    await a.write("s.md", "keep me safe\n");
    await a.sync();
    await b.sync();
    server.cli("verify");
    await b.sync();
    assert.ok((b.status?.storage?.verifiedAt ?? 0) > 0, JSON.stringify(b.status));
    assert.equal(b.status?.storage?.damaged, 0);
    // Блобы пропали с сервера: verify просит их у устройств (код выхода 1).
    const blobs = join(server.data, "vaults", "storage", "blobs");
    for (const d of await fsp.readdir(blobs)) await fsp.rm(join(blobs, d), { recursive: true });
    assert.throws(() => server.cli("verify"));
    await b.sync();
    const n = b.notices.filter((x) => x.kind === "storageDamaged");
    assert.deepEqual(n, [{ kind: "storageDamaged", damaged: 1, serverProblem: false }]);
    // b залил целую копию; следующий ответ сервера — без повреждений.
    await b.sync();
    assert.equal(b.status?.storage?.damaged, 0);
    server.cli("verify");
    await a.stop();
    await b.stop();
  });

  test("отозванный токен останавливает синк", async () => {
    const token = server.token("revoke", "gone");
    const c = await TestClient.create(server, { name: "gone", token });
    server.cli("token", "revoke", "--name", "gone", "--vault", "revoke");
    await c.write("x.md", "x\n");
    await c.sync();
    assert.equal(c.status?.state, "blocked");
    assert.ok(c.notices.some((n) => n.kind === "unauthorized"));
    await c.stop();
  });
});

describe("команды окон", () => {
  test("конфликты: список и выбор своей версии", async () => {
    const [a, b] = await pair("ui-conflicts");
    await a.write("c.md", "x\ny\nz\n");
    await a.sync();
    await b.sync();
    await a.write("c.md", "x\nA\nz\n");
    await b.write("c.md", "x\nB\nz\n");
    await a.sync();
    await b.sync();
    const r = await b.runner.command({ type: "conflicts" });
    assert.equal(r.type, "conflicts");
    assert.ok(r.type === "conflicts" && r.items.length === 1);
    const c = r.type === "conflicts" ? r.items[0] : undefined;
    assert.ok(c);
    b.runner.send({ type: "resolve", id: c.id, choice: "keepMine" });
    await b.runner.idle();
    await b.sync();
    await a.sync();
    assert.equal(await a.read("c.md"), "x\nB\nz\n", "своя версия ушла на сервер");
    assert.equal(await b.read(c.copy), null, "копия убрана");
    const after = await b.runner.command({ type: "conflicts" });
    assert.ok(after.type === "conflicts" && after.items.length === 0);
    await a.stop();
    await b.stop();
  });

  test("конфликт решается при long-poll: settled не ждёт висящий /v1/wait", { timeout: 20_000 }, async () => {
    const [a, b] = await pair("ui-conflicts-wait");
    await a.write("c.md", "x\ny\nz\n");
    await a.sync();
    await b.sync();
    await a.write("c.md", "x\nA\nz\n");
    await b.write("c.md", "x\nB\nz\n");
    await a.sync();
    await b.sync();
    await b.restart({ useWait: true });
    const r = await b.runner.command({ type: "conflicts" });
    const c = r.type === "conflicts" ? r.items[0] : undefined;
    assert.ok(c);
    b.runner.send({ type: "resolve", id: c.id, choice: "keepMine" });
    let idle = false;
    void b.runner.idle().then(() => (idle = true));
    await b.runner.settled();
    assert.equal(idle, false, "long-poll в полёте");
    assert.equal(await b.read(c.copy), null, "копия убрана");
    const after = await b.runner.command({ type: "conflicts" });
    assert.ok(after.type === "conflicts" && after.items.length === 0);
    await a.stop();
    await b.stop();
  });

  test("корзина сервера: восстановление удалённого", async () => {
    const [a, b] = await pair("ui-deleted");
    await a.write("gone.md", "keep me\n");
    await a.sync();
    await b.sync();
    await fsp.rm(join(a.vault, "gone.md"));
    await a.sync();
    const list = await b.runner.command({ type: "listDeleted" });
    assert.ok(list.type === "deleted" && list.items.some((d) => d.path === "gone.md"), JSON.stringify(list));
    const r = await b.runner.command({ type: "restoreDeleted", paths: ["gone.md"] });
    assert.deepEqual(r, { type: "restored", count: 1 });
    await b.sync();
    await a.sync();
    assert.equal(await a.read("gone.md"), "keep me\n");
    await a.stop();
    await b.stop();
  });

  test("корзина сервера: стирается только показанное удаление", async () => {
    const [a, b] = await pair("ui-purge-seq");
    await a.write("x.md", "one\n");
    await a.sync();
    await fsp.rm(join(a.vault, "x.md"));
    await a.sync();
    const shown = await b.runner.command({ type: "listDeleted" });
    const item = shown.type === "deleted" ? shown.items.find((d) => d.path === "x.md") : undefined;
    assert.ok(item, JSON.stringify(shown));
    // Пока окно открыто, файл вернули и удалили снова — это уже другое удаление.
    await a.write("x.md", "two\n");
    await a.sync();
    await fsp.rm(join(a.vault, "x.md"));
    await a.sync();
    const stale = await b.runner.command({ type: "purgeDeleted", paths: ["x.md"], seqs: [item.seq] });
    assert.deepEqual(stale, { type: "restored", count: 0 });
    const now = await b.runner.command({ type: "listDeleted" });
    const fresh = now.type === "deleted" ? now.items.find((d) => d.path === "x.md") : undefined;
    assert.ok(fresh && fresh.seq > item.seq, JSON.stringify(now));
    const r = await b.runner.command({ type: "purgeDeleted", paths: ["x.md"], seqs: [fresh.seq] });
    assert.deepEqual(r, { type: "restored", count: 1 });
    await a.stop();
    await b.stop();
  });

  test("история: возврат старой ревизии", async () => {
    const [a, b] = await pair("ui-history");
    await a.write("h.md", "v1\n");
    await a.sync();
    await a.write("h.md", "v2\n");
    await a.sync();
    const h = await a.runner.command({ type: "history", path: "h.md" });
    assert.ok(h.type === "history" && h.revisions.length === 2, JSON.stringify(h));
    const oldest = h.type === "history" ? h.revisions[h.revisions.length - 1] : undefined;
    assert.ok(oldest);
    const r = await a.runner.command({ type: "restoreRevision", path: "h.md", rev: oldest.rev });
    assert.notEqual(r.type, "error", JSON.stringify(r));
    await a.sync();
    await b.sync();
    assert.equal(await a.read("h.md"), "v1\n");
    assert.equal(await b.read("h.md"), "v1\n");
    await a.stop();
    await b.stop();
  });
});

describe("настройки", () => {
  test("шифрование: включение, пароль на втором устройстве, смена пароля", async () => {
    const [a, b] = await pair("ui-crypto");
    await a.write("secret.md", "top secret\n");
    await a.sync();
    await b.sync();
    a.runner.send({ type: "enableEncryption", password: "correct horse battery staple", remember: true });
    await a.sync();
    assert.ok(a.notices.some((n) => n.kind === "encryptionEnabled"), JSON.stringify(a.notices));
    assert.equal(a.status?.encrypted, true);
    assert.ok(a.rememberedKey, "ключ запомнен по просьбе пользователя");

    await b.write("from-b.md", "b\n");
    await b.sync();
    assert.equal(b.status?.state, "needPassword");
    b.runner.send({ type: "password", password: "correct horse battery staple", remember: false });
    await b.runner.idle();
    await b.sync();
    await a.sync();
    assert.equal(await a.read("from-b.md"), "b\n", "правка, сделанная до ввода пароля, дошла зашифрованной");

    a.runner.send({ type: "changePassword", old: "correct horse battery staple", new: "another long passphrase here" });
    await a.runner.idle();
    assert.ok(a.notices.some((n) => n.kind === "passwordChanged"));
    // Новое устройство входит уже с новым паролем.
    const c = await TestClient.create(server, { name: "c", token: server.token("ui-crypto", "c") });
    await c.sync();
    c.runner.send({ type: "password", password: "another long passphrase here", remember: false });
    await c.runner.idle();
    await c.sync();
    assert.equal(await c.read("secret.md"), "top secret\n");
    await a.stop();
    await b.stop();
    await c.stop();
  });

  test("смена ключа: перешифровка, пароль на другом устройстве, новая фраза", async () => {
    const PW = "correct horse battery staple";
    const [a, b] = await pair("ui-rekey");
    await a.write("secret.md", "top secret\n");
    await a.sync();
    a.runner.send({ type: "enableEncryption", password: PW, remember: true, recovery: true });
    await a.sync();
    b.runner.send({ type: "password", password: PW, remember: true });
    await b.runner.idle();
    await b.sync();
    const phrases = (): string[][] => a.notices.flatMap((n) => (n.kind === "recoveryPhrase" ? [n.words] : []));
    const oldWords = phrases()[0] ?? [];
    // неверный пароль — ответ сразу
    const bad = await a.runner.command({ type: "rekey", password: "wrong", remember: true });
    assert.ok(bad.type === "error" && bad.code === "wrong_password", JSON.stringify(bad));
    const ok = await a.runner.command({ type: "rekey", password: PW, remember: true });
    assert.equal(ok.type, "ok", JSON.stringify(ok));
    await a.sync();
    assert.ok(a.notices.some((n) => n.kind === "rekeyDone"), JSON.stringify(a.notices));
    assert.equal(phrases().length, 2, "новая фраза показана");
    // запомненный на b ключ — прежний: просит пароль, дальше как обычно
    await b.write("from-b.md", "b\n");
    await b.sync();
    assert.equal(b.status?.state, "needPassword");
    b.runner.send({ type: "password", password: PW, remember: true });
    await b.runner.idle();
    await b.sync();
    await a.sync();
    assert.equal(await a.read("from-b.md"), "b\n");
    assert.equal(await b.read("secret.md"), "top secret\n");
    // прежняя фраза больше не открывает vault
    const old = await b.runner.command({ type: "recover", phrase: oldWords.join(" "), newPassword: "x y z", remember: true });
    assert.ok(old.type === "error" && old.code === "wrong_phrase", JSON.stringify(old));
    await a.stop();
    await b.stop();
  });

  test("фраза восстановления: при включении, вход по фразе, удаление", async () => {
    const PW = "correct horse battery staple";
    const [a, b] = await pair("ui-recovery");
    await a.write("secret.md", "top secret\n");
    await a.sync();
    a.runner.send({ type: "enableEncryption", password: PW, remember: true, recovery: true });
    await a.sync();
    const shown = a.notices.filter((n) => n.kind === "recoveryPhrase");
    assert.equal(shown.length, 1, "фраза показана ровно один раз");
    const words = shown[0]?.kind === "recoveryPhrase" ? shown[0].words : [];
    assert.equal(words.length, 24);
    assert.equal(a.status?.recovery, true);
    // фраза не попала ни в журнал, ни в хранилище плагина (индекс, кэш)
    const sample = words.slice(0, 4).join(" ");
    assert.ok(!a.logs.some((l) => l.includes(sample)), "фраза в журнале");
    for (const f of await fsp.readdir(a.store, { recursive: true })) {
      const st = await fsp.stat(join(a.store, f));
      if (!st.isFile()) continue;
      const text = (await fsp.readFile(join(a.store, f))).toString("latin1");
      assert.ok(!text.includes(sample), `фраза в ${f}`);
    }
    // устройство без пароля входит фразой с новым паролем
    await b.sync();
    assert.equal(b.status?.state, "needPassword");
    const bad = await b.runner.command({ type: "recover", phrase: [...words.slice(1), words[0]].join(" "), newPassword: "x", remember: true });
    assert.equal(bad.type, "error");
    const ok = await b.runner.command({ type: "recover", phrase: words.join(" "), newPassword: "the new password", remember: true });
    assert.equal(ok.type, "ok", JSON.stringify(ok));
    await b.sync();
    assert.equal(await b.read("secret.md"), "top secret\n");
    // a с запомненным ключом продолжает работать
    await b.write("after.md", "after recovery\n");
    await b.sync();
    await a.sync();
    assert.equal(await a.read("after.md"), "after recovery\n");
    // новая фраза отменяет старую, удаление убирает
    const created = await a.runner.command({ type: "createRecovery", password: "the new password" });
    assert.equal(created.type, "recoveryPhrase");
    const old = await b.runner.command({ type: "recover", phrase: words.join(" "), newPassword: "y", remember: true });
    assert.ok(old.type === "error" && old.code === "wrong_phrase", JSON.stringify(old));
    const removed = await a.runner.command({ type: "removeRecovery", password: "the new password" });
    assert.equal(removed.type, "ok");
    await a.sync();
    assert.equal(a.status?.recovery, false);
    await a.stop();
    await b.stop();
  });

  test("устройства: список и отзыв; окно хранения; ссылка подключения и QR", async () => {
    const [a, b] = await pair("ui-devices");
    await a.sync();
    await b.sync();
    const list = await a.runner.command({ type: "devices" });
    assert.ok(list.type === "devices");
    const devs = list.type === "devices" ? list.devices : [];
    assert.deepEqual(devs.map((d) => d.name).sort(), ["a", "b"]);
    assert.equal(devs.filter((d) => d.current).length, 1);
    const bId = devs.find((d) => d.name === "b")?.id ?? -1;
    assert.deepEqual(await a.runner.command({ type: "revokeDevice", id: bId }), { type: "ok" });
    await b.sync();
    assert.equal(b.status?.state, "blocked");

    assert.deepEqual(await a.runner.command({ type: "setRetention", days: 45 }), { type: "retention", days: 45 });
    assert.deepEqual(await a.runner.command({ type: "getRetention" }), { type: "retention", days: 45 });

    const join = await a.runner.command({ type: "createJoin", name: "tablet" });
    assert.equal(join.type, "join");
    if (join.type !== "join") return;
    const { qrModules } = await import("../pkg/selfsync_wasm.js");
    const m = qrModules(join.url);
    const width = m[0] ?? 0;
    assert.ok(width >= 21 && m.length === 1 + width * width, `ширина ${width}`);
    // Код из ссылки действительно подключает.
    const fresh = await TestClient.create(server, { name: "tablet" });
    const r = await fresh.runner.command({ type: "redeem", code: join.code, name: "tablet" });
    assert.equal(r.type, "token");
    await a.stop();
    await b.stop();
    await fresh.stop();
  });
});

describe("настройки Obsidian", () => {
  const ALL = { appearance: true, hotkeys: true, snippets: true, pluginList: true, pluginSettings: true, editor: true };
  /** Конфигурация ядра, как её собирает плагин. */
  const cfg = (presets: typeof DEFAULT_CONFIG_SYNC): EngineConfig => ({
    excludes: buildRules(".obsidian", presets, []),
    hardExcludes: [".obsidian/plugins/selfsync/", ".trash/"],
    noMerge: [".obsidian/**"],
  });
  const settingsFiles: Record<string, string> = {
    ".obsidian/hotkeys.json": '{"a":1}\n',
    ".obsidian/appearance.json": '{"theme":"obsidian"}\n',
    ".obsidian/themes/Minimal/theme.css": "body{}\n",
    ".obsidian/snippets/wide.css": ".x{}\n",
    ".obsidian/community-plugins.json": '["dataview"]\n',
    ".obsidian/plugins/dataview/main.js": "module.exports={}\n",
    ".obsidian/plugins/dataview/manifest.json": '{"id":"dataview"}\n',
    ".obsidian/plugins/dataview/data.json": '{"x":1}\n',
    ".obsidian/app.json": '{"vimMode":true}\n',
    // никогда
    ".obsidian/plugins/selfsync/data.json": '{"token":"ns_secret"}\n',
    ".obsidian/workspace.json": '{"layout":1}\n',
    ".obsidian/cache/x.lock": "1\n",
  };

  test("пресеты переносят выбранное, токен selfsync и раскладка окон не уходят никогда", async () => {
    const token = server.token("cfgsync", "a");
    const a = await TestClient.create(server, { name: "a", token, config: cfg(ALL) });
    const b = await TestClient.create(server, { name: "b", token: server.token("cfgsync", "b"), config: cfg(ALL) });
    // «Сервер глазами всего»: клиент без исключений видит всё, что на сервере.
    const all = await TestClient.create(server, { name: "all", token: server.token("cfgsync", "all"), config: { excludes: [], hardExcludes: [] } });
    for (const [p, text] of Object.entries(settingsFiles)) await a.write(p, text);
    await a.sync();
    await b.sync();
    await all.sync();
    const onServer = await all.files();
    for (const p of Object.keys(settingsFiles)) {
      const never = p.includes("/selfsync/") || p.endsWith("workspace.json") || p.includes("/cache/");
      assert.equal(onServer.has(p), !never, `${p} на сервере`);
      assert.equal(await b.read(p), never ? null : settingsFiles[p], `${p} у b`);
    }
    // выключенный пресет: файлы остаются и на сервере, и у второго устройства
    await a.restart({ ...cfg({ ...ALL, hotkeys: false }) });
    await a.write(".obsidian/hotkeys.json", '{"changed":"here only"}\n');
    await a.sync();
    await all.sync();
    assert.equal((await all.files()).get(".obsidian/hotkeys.json"), '{"a":1}\n');
    await b.sync();
    assert.equal(await b.read(".obsidian/hotkeys.json"), '{"a":1}\n');
    for (const c of [a, b, all]) await c.stop();
  });

  test("одновременная правка hotkeys.json: валидный JSON, без копий", async () => {
    const a = await TestClient.create(server, { name: "a", token: server.token("cfgmerge", "a"), config: cfg(ALL) });
    const b = await TestClient.create(server, { name: "b", token: server.token("cfgmerge", "b"), config: cfg(ALL) });
    await a.write(".obsidian/hotkeys.json", '{\n  "a": 1,\n  "b": 2\n}\n');
    await a.sync();
    await b.sync();
    await a.write(".obsidian/hotkeys.json", '{\n  "a": "from a",\n  "b": 2\n}\n');
    await new Promise((r) => setTimeout(r, 20));
    await b.write(".obsidian/hotkeys.json", '{\n  "a": 1,\n  "b": "from b"\n}\n');
    await a.sync();
    await b.sync();
    await a.sync();
    const ta = await a.read(".obsidian/hotkeys.json");
    assert.equal(ta, await b.read(".obsidian/hotkeys.json"));
    assert.deepEqual(JSON.parse(ta ?? ""), { a: 1, b: "from b" }, "побеждает более поздняя правка");
    // b правил позже и синхронизировался вторым: оставлена его версия, и он об этом знает
    const over = b.notices.filter((n) => n.kind === "settingsOverwritten");
    assert.deepEqual(over, [{ kind: "settingsOverwritten", keptLocal: [".obsidian/hotkeys.json"], keptRemote: [] }], JSON.stringify(b.notices));
    assert.ok(!a.notices.some((n) => n.kind === "settingsOverwritten"), "у a расхождения не было");
    for (const c of [a, b]) {
      const names = [...(await c.files()).keys()];
      assert.ok(!names.some((n) => n.includes("(conflict") || n.includes(" (")), names.join(", "));
      assert.ok(!c.notices.some((n) => n.kind === "conflict"));
    }
    for (const c of [a, b]) await c.stop();
  });
});

/** fs, у которого `lstat` пути на `suffix` падает с EIO, пока `fail.on`. */
function failingLstat(suffix: string, fail: { on: boolean }): typeof fsp {
  return {
    ...fsp,
    lstat: (async (...args: Parameters<typeof fsp.lstat>) => {
      if (fail.on && String(args[0]).endsWith(suffix)) throw Object.assign(new Error("EIO (тест)"), { code: "EIO" });
      return fsp.lstat(...args);
    }) as typeof fsp.lstat,
  } as typeof fsp;
}

/** fs, у которого каждый `write` открытого файла пишет не больше половины (и хотя
 *  бы байт): так ведёт себя запись при заполненном диске или квоте. */
function shortWrites(): typeof fsp {
  return {
    ...fsp,
    open: (async (...args: Parameters<typeof fsp.open>) => {
      const h = await fsp.open(...args);
      return new Proxy(h, {
        get(t, k) {
          if (k === "write") {
            return (buf: Uint8Array, off: number, len: number, pos: number) => t.write(buf, off, Math.max(1, Math.floor(len / 2)), pos);
          }
          const v = Reflect.get(t, k) as unknown;
          return typeof v === "function" ? v.bind(t) : v;
        },
      });
    }) as typeof fsp.open,
  } as typeof fsp;
}

describe("сбои файловой системы", () => {
  test("ошибка lstat при полном обходе не превращается в удаление (#8)", async () => {
    const fail = { on: false };
    const a = await TestClient.create(server, { name: "a", token: server.token("lstat-eio", "a") });
    const b = await TestClient.create(server, {
      name: "b",
      token: server.token("lstat-eio", "b"),
      backend: (vault, store) => new NodeBackend(vault, store, failingLstat("/important.md", fail), { caseSensitive: true }),
    });
    await a.write("important.md", "very important\n");
    await a.sync();
    await b.sync();
    assert.equal(await b.read("important.md"), "very important\n");

    fail.on = true;
    const before = b.notices.length;
    await b.sync();
    assert.equal(b.status?.state, "error");
    assert.ok(!b.notices.slice(before).some((n) => n.kind === "synced" && n.pushed.includes("important.md")), JSON.stringify(b.notices));
    await a.sync();
    assert.equal(await a.read("important.md"), "very important\n");

    fail.on = false;
    await b.sync();
    await a.sync();
    assert.equal(b.status?.state, "idle");
    assert.equal(await a.read("important.md"), "very important\n");
    for (const c of [a, b]) await c.stop();
  });

  test("папка без права входа (EACCES): ошибка синка, файлы целы на всех устройствах (#8)", { skip: process.getuid?.() === 0 }, async () => {
    const a = await TestClient.create(server, { name: "a", token: server.token("eacces", "a") });
    const b = await TestClient.create(server, { name: "b", token: server.token("eacces", "b") });
    for (let i = 0; i < 5; i++) await a.write(`dir/n${i}.md`, `note ${i}\n`);
    await a.write("top.md", "top\n");
    await a.sync();
    await b.sync();

    const dir = join(b.vault, "dir");
    await fsp.chmod(dir, 0o644); // чтение есть, входа нет: readdir работает, lstat детей — EACCES
    try {
      await b.sync();
      assert.equal(b.status?.state, "error");
    } finally {
      await fsp.chmod(dir, 0o755);
    }
    await a.sync();
    assert.deepEqual([...(await a.files()).keys()].sort(), ["dir/n0.md", "dir/n1.md", "dir/n2.md", "dir/n3.md", "dir/n4.md", "top.md"]);
    for (const c of [a, b]) await c.stop();
  });

  test("много исчезнувших файлов: синк стоит до подтверждения, удаления уходят только после него", async () => {
    const [a, b] = await pair("mass-delete");
    for (let i = 0; i < 60; i++) await a.write(`n/${i}.md`, `note ${i}\n`);
    await a.sync();
    await b.sync();
    assert.equal((await b.files()).size, 60);

    // Как пустая точка монтирования или папка, пропавшая, пока Obsidian закрыт.
    b.runner.stop();
    await fsp.rm(join(b.vault, "n"), { recursive: true });
    await b.restart();
    assert.equal(b.status?.state, "blocked");
    assert.equal(b.status?.reason, "mass_delete");
    assert.ok(b.notices.some((n) => n.kind === "massDelete" && n.count === 60 && n.total === 60), JSON.stringify(b.notices));
    await a.sync();
    assert.equal((await a.files()).size, 60, "до подтверждения удаления не уходят");

    // Подтверждение — удаления на всех устройствах.
    assert.deepEqual(await b.runner.command({ type: "allowDeletes" }), { type: "ok" });
    await b.runner.idle();
    assert.equal(b.status?.state, "idle");
    // На другом устройстве 60 удалений с сервера разом — тоже только с подтверждения.
    await a.sync();
    assert.equal(a.status?.state, "blocked");
    assert.equal(a.status?.reason, "mass_delete");
    assert.ok(a.notices.some((n) => n.kind === "remoteMassDelete" && n.count === 60 && n.total === 60), JSON.stringify(a.notices));
    assert.equal((await a.files()).size, 60, "до подтверждения ничего не удалено");
    assert.deepEqual(await a.runner.command({ type: "allowDeletes" }), { type: "ok" });
    await a.runner.idle();
    assert.equal(a.status?.state, "idle");
    assert.equal((await a.files()).size, 0);
    for (const c of [a, b]) await c.stop();
  });

  test("короткие записи дописываются: заметка и большой файл приходят целиком (#9)", async () => {
    const a = await TestClient.create(server, { name: "a", token: server.token("short-write", "a") });
    const b = await TestClient.create(server, {
      name: "b",
      token: server.token("short-write", "b"),
      backend: (vault, store) => new NodeBackend(vault, store, shortWrites(), { caseSensitive: true }),
    });
    const note = "complete replacement content from the server";
    const big = new Uint8Array(9 * 1024 * 1024 + 123);
    for (let i = 0; i < big.length; i++) big[i] = (i * 7 + (i >> 13)) & 0xff;
    await a.write("short.md", note);
    await a.write("big.bin", big);
    await a.sync();
    await b.sync();
    assert.equal(b.status?.state, "idle");
    assert.equal(await b.read("short.md"), note);
    assert.deepEqual(new Uint8Array(await fsp.readFile(join(b.vault, "big.bin"))), big);

    // Полный обход B не находит «правок» и ничего не отправляет обратно.
    await b.restart();
    await a.sync();
    assert.equal(await a.read("short.md"), note);
    for (const c of [a, b]) await c.stop();
  });
});

describe("символические ссылки (#10)", () => {
  /** Внешний каталог рядом с vault'ом B (удаляется вместе с клиентом) и ссылка
   *  на него `linked` внутри vault'а. */
  async function linkOut(c: TestClient, name = "linked"): Promise<string> {
    const ext = join(c.vault, "..", "external");
    await fsp.mkdir(ext, { recursive: true });
    await fsp.symlink(ext, join(c.vault, name), "dir");
    return ext;
  }

  const linkNotices = (c: TestClient) => c.notices.flatMap((n) => (n.kind === "linksSkipped" ? [n.paths] : []));

  test("под ссылку на папку ничего не скачивается, и файл не удаляется на других устройствах", async () => {
    const [a, b] = await pair("link-out");
    const ext = await linkOut(b);
    await a.write("linked/new.md", "from A\n");
    await a.write("top.md", "top\n");
    await a.sync();
    await b.sync();
    assert.deepEqual(await fsp.readdir(ext), [], "за пределы vault'а ничего не записано");
    assert.equal(await b.read("top.md"), "top\n");
    assert.deepEqual(linkNotices(b), [["linked"]]);
    assert.equal(b.status?.state, "idle");

    // Полный обход B после перезапуска: ссылка известна — без повторного
    // уведомления, и файл под ней не считается удалённым.
    await b.restart();
    await b.sync();
    await a.sync();
    assert.equal(await a.read("linked/new.md"), "from A\n");
    assert.deepEqual(linkNotices(b), [["linked"]]);
    assert.deepEqual(await fsp.readdir(ext), []);
    for (const c of [a, b]) await c.stop();
  });

  test("файл во внешнем каталоге не перезаписывается и не уходит на сервер", async () => {
    const [a, b] = await pair("link-pre");
    const ext = await linkOut(b);
    await fsp.writeFile(join(ext, "pre.md"), "external original\n");
    await a.write("linked/pre.md", "remote version\n");
    await a.sync();
    await b.sync();
    await a.sync();
    assert.deepEqual(await fsp.readdir(ext), ["pre.md"]);
    assert.equal(await fsp.readFile(join(ext, "pre.md"), "utf8"), "external original\n");
    assert.deepEqual([...(await a.files()).keys()], ["linked/pre.md"], "копия внешнего файла не появилась");
    assert.equal(await a.read("linked/pre.md"), "remote version\n");
    for (const c of [a, b]) await c.stop();
  });

  test("папку заменили ссылкой: удаления не уходят; ссылку убрали — файлы приходят снова", async () => {
    const [a, b] = await pair("link-replace");
    await a.write("linked/x.md", "x\n");
    await a.write("linked/y.md", "y\n");
    await a.sync();
    await b.sync();
    assert.equal(await b.read("linked/x.md"), "x\n");

    // Папку на B перенесли наружу и оставили ссылку.
    const ext = join(b.vault, "..", "external");
    await fsp.rename(join(b.vault, "linked"), ext);
    await fsp.symlink(ext, join(b.vault, "linked"), "dir");
    await b.restart();
    await b.sync();
    await a.write("linked/z.md", "z\n");
    await a.sync();
    await b.sync();
    assert.deepEqual([...(await a.files()).keys()].sort(), ["linked/x.md", "linked/y.md", "linked/z.md"]);
    assert.deepEqual((await fsp.readdir(ext)).sort(), ["x.md", "y.md"], "внешний каталог не тронут");

    // Ссылку убрали: всё, что пропущено под ней, приходит с сервера.
    await fsp.unlink(join(b.vault, "linked"));
    await b.restart();
    await b.sync();
    assert.deepEqual([...(await b.files()).keys()].sort(), ["linked/x.md", "linked/y.md", "linked/z.md"]);
    assert.equal(await b.read("linked/z.md"), "z\n");
    for (const c of [a, b]) await c.stop();
  });

  test("на месте файла ссылка: внешний файл не читается и не отправляется", async () => {
    const [a, b] = await pair("link-leaf");
    const ext = join(b.vault, "..", "external");
    await fsp.mkdir(ext, { recursive: true });
    await fsp.writeFile(join(ext, "secret.md"), "secret\n");
    await b.write("plain.md", "plain\n");
    await fsp.symlink(join(ext, "secret.md"), join(b.vault, "leaf.md"));
    await b.sync();
    await a.sync();
    assert.deepEqual([...(await a.files()).keys()], ["plain.md"]);
    assert.deepEqual(linkNotices(b), [["leaf.md"]]);
    assert.equal(await fsp.readFile(join(ext, "secret.md"), "utf8"), "secret\n");
    for (const c of [a, b]) await c.stop();
  });
});

describe("длинные имена (#11)", () => {
  test("имя на 255 байт: приходит, правится и удаляется на другом устройстве", async () => {
    const a = await TestClient.create(server, { name: "a", token: server.token("long-names", "a") });
    const b = await TestClient.create(server, { name: "b", token: server.token("long-names", "b") });
    const names = [`${"a".repeat(252)}.md`, `${"я".repeat(126)}.md`, `dir/${"d".repeat(252)}.md`];
    const big = `${"e".repeat(251)}.bin`;
    for (const n of names) await a.write(n, `v1 ${n.length}\n`);
    await a.write(big, new Uint8Array(9 * 1024 * 1024).fill(7));
    await a.sync();
    await b.sync();
    for (const n of names) assert.equal(await b.read(n), `v1 ${n.length}\n`, n);
    assert.equal((await fsp.stat(join(b.vault, big))).size, 9 * 1024 * 1024);
    assert.ok(!b.notices.some((n) => n.kind === "error"), JSON.stringify(b.notices));

    for (const n of names) await a.write(n, `v2 ${n.length}\n`);
    await a.sync();
    await b.sync();
    for (const n of names) assert.equal(await b.read(n), `v2 ${n.length}\n`, n);

    for (const n of names) await fsp.rm(join(a.vault, n));
    await a.sync();
    await b.sync();
    for (const n of names) assert.equal(await b.read(n), null, n);
    const left = (await fsp.readdir(b.vault, { recursive: true })).filter((n) => n.endsWith(".selfsync-tmp"));
    assert.deepEqual(left, []);
    for (const c of [a, b]) await c.stop();
  });

  test("длинное NFD-имя не останавливает синк остальных файлов", async () => {
    const a = await TestClient.create(server, { name: "a", token: server.token("long-nfd", "a") });
    const b = await TestClient.create(server, { name: "b", token: server.token("long-nfd", "b") });
    // 247 байт в NFD, 245 в NFC: `{nfc}.nfc.selfsync-tmp` не поместилось бы в 255.
    const nfd = `${"f".repeat(240)}й.md`;
    const nfc = nfd.normalize("NFC");
    await a.write(nfd, "nfd\n");
    await a.write("normal.md", "normal\n");
    await a.sync();
    await b.sync();
    assert.equal(a.status?.state, "idle");
    assert.equal(await b.read("normal.md"), "normal\n");
    assert.equal(await b.read(nfc), "nfd\n");
    assert.deepEqual(await fsp.readdir(a.vault).then((l) => l.filter((n) => n.startsWith("f"))), [nfc]);
    for (const c of [a, b]) await c.stop();
  });
});
