// Язык сообщений ядра и внутренних ошибок плагина: русский или английский, по языку
// Obsidian. Ставится при создании движка.

import assert from "node:assert/strict";
import { test } from "node:test";

import { phraseEncode } from "../pkg/selfsync_wasm.js";
import { Runner } from "../src/engine.ts";
import type { Executor } from "../src/executor.ts";
import { setLanguage } from "../src/i18n.ts";
import { loadWasm } from "./harness.ts";

test("ядро и плагин говорят на языке Obsidian, прочие языки — по-английски", async () => {
  await loadWasm();
  const texts = (code: string): [string, string] => {
    setLanguage(code);
    const logs: string[] = [];
    const r = new Runner({}, null, {} as Executor, { log: (_level, m) => logs.push(m) });
    r.send({ type: "command", req: 1, command: { type: "unknown" } } as never);
    r.stop();
    let core = "";
    try {
      phraseEncode(new Uint8Array(1));
    } catch (e) {
      core = String(e);
    }
    return [logs.join("\n"), core];
  };
  for (const code of ["en", "de"]) {
    const [plugin, core] = texts(code);
    assert.match(plugin, /the core rejected a command/);
    assert.match(core, /exactly 32 bytes are required/);
  }
  const [plugin, core] = texts("ru");
  assert.match(plugin, /ядро отклонило команду/);
  assert.match(core, /нужно ровно 32 байта/);
  setLanguage("en");
});
