#!/usr/bin/env bash
# Сборка ядра для плагина: wasm32 → wasm-bindgen (--target web) → wasm-opt -Oz.
# Результат — plugin/pkg/, его встраивает в main.js esbuild. pkg лежит в git: каталог
# Obsidian собирает плагин из репозитория без Rust и сравнивает main.js с релизом.
#
#   scripts/build-wasm.sh          собрать; изменившийся plugin/pkg закоммитить
#   scripts/build-wasm.sh check    собрать и сравнить с тем, что в git (CI)
set -euo pipefail
cd "$(dirname "$0")/.."

# Версии закреплены, иначе байты не совпадут. Крейт wasm-opt 0.116.1 — binaryen 116.
need() {
  local have
  have=$("$1" --version 2>/dev/null | grep -o '[0-9][0-9.]*' | head -1) || true
  if [ "$have" != "$2" ]; then
    echo "нужен $1 $2 (сейчас: ${have:-нет}): cargo install $3 --version $4 --locked" >&2
    exit 1
  fi
}
bindgen=$(grep -A1 '^name = "wasm-bindgen"$' Cargo.lock | sed -n 's/^version = "\(.*\)"/\1/p')
need wasm-bindgen "$bindgen" wasm-bindgen-cli "$bindgen"
need wasm-opt 116 wasm-opt 0.116.1

# Пути машины (реестр cargo, тулчейн, каталог сборки) не попадают в WASM: сборка
# одного коммита одинакова на любой машине. С компонентом rust-src пути std ведут
# в его исходники, без него — на виртуальный /rustc/<коммит>: приводим к нему
# (из нескольких подходящих правил действует последнее).
sysroot=$(rustc --print sysroot)
commit=$(rustc -vV | sed -n 's/^commit-hash: //p')
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry/src=/cargo \
--remap-path-prefix=$sysroot=/rust --remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/$commit \
--remap-path-prefix=$PWD=/selfsync"

cargo build --locked -p selfsync-wasm --target wasm32-unknown-unknown --profile wasm
if grep -aq -e "$HOME" -e "$PWD" target/wasm32-unknown-unknown/wasm/selfsync_wasm.wasm; then
  echo "в WASM остались пути этой машины" >&2
  exit 1
fi
wasm-bindgen --target web --out-dir plugin/pkg \
  target/wasm32-unknown-unknown/wasm/selfsync_wasm.wasm
# Ревью каталога Obsidian не пропускает общий «eslint-disable» без правил и причины,
# а wasm-bindgen пишет его в начало каждого .d.ts: убрать (типам он не нужен).
for f in plugin/pkg/*.d.ts; do
  grep -v -x -e '/\* tslint:disable \*/' -e '/\* eslint-disable \*/' "$f" > "$f.tmp"
  mv "$f.tmp" "$f"
done
wasm-opt -Oz \
  --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
  --enable-mutable-globals --enable-reference-types --enable-multivalue \
  plugin/pkg/selfsync_wasm_bg.wasm -o plugin/pkg/selfsync_wasm_bg.wasm

size=$(stat -c %s plugin/pkg/selfsync_wasm_bg.wasm 2>/dev/null || stat -f %z plugin/pkg/selfsync_wasm_bg.wasm)
limit=$((1536 * 1024))
echo "selfsync_wasm_bg.wasm: $size байт (бюджет $limit)"
if [ "$size" -gt "$limit" ]; then
  echo "WASM больше бюджета 1,5 МБ" >&2
  exit 1
fi

if [ "${1:-}" = check ] && [ -n "$(git status --porcelain -- plugin/pkg)" ]; then
  git status --short -- plugin/pkg >&2
  echo "plugin/pkg в git не совпадает со сборкой ядра: запустите scripts/build-wasm.sh и закоммитьте plugin/pkg" >&2
  exit 1
fi
