# VAegis Community Third-Party Software & AI Model Licenses (`THIRD_PARTY_LICENSES.md`)

> **Generated Deterministically:** `2026-12-15` from real `cargo metadata --format-version 1` and `apps/vaegis-desktop/node_modules/.pnpm` manifests (zero fabricated entries).
> **Workspaces Audited:** `Cargo.toml` (`vaegis-public`), `apps/vaegis-desktop/src-tauri/Cargo.toml`, and `apps/vaegis-desktop/package.json` (`pnpm-lock.yaml`).

---

## 1. Executive Copyleft & License Compliance Audit

| Scope | Unique Third-Party Packages | GPL / AGPL / SSPL (Non-Permissive) | Pure MPL-2.0 (Unmodified) | Unicode-3.0 | CC-BY-4.0 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Rust Crates (`vaegis-public`: 523, `vaegis-desktop/src-tauri`: 686) | **702** | **0** | **6** | **19** | **0** |
| JavaScript / TypeScript (`apps/vaegis-desktop` pnpm store) | **26** | **0** | **2** | **0** | **0** |
| **Total Audited Software Dependencies** | **728** | **0** | **8** | **19** | **0** |

- **Strong Copyleft Gate (`GPL` / `AGPL` / `SSPL`):** **PASS (`0` runtime crates / `0` JS packages).**
- **Permissive Election on Multi-Licensed Crates:** Where an upstream crate offers a multi-license choice including a weak-copyleft option, VAegis Community explicitly elects the permissive **MIT** or **Apache-2.0** license:
  - `htmlescape 0.3.1` (`Apache-2.0 / MIT / MPL-2.0`) — **Elected:** `Apache-2.0` / `MIT` (workspaces: `vaegis-desktop/src-tauri, vaegis-public`).
  - `r-efi 5.3.0` (`MIT OR Apache-2.0 OR LGPL-2.1-or-later`) — **Elected:** `Apache-2.0` / `MIT` (workspaces: `vaegis-desktop/src-tauri, vaegis-public`).
  - `r-efi 7.2.0` (`MIT OR Apache-2.0 OR LGPL-2.1-or-later`) — **Elected:** `Apache-2.0` / `MIT` (workspaces: `vaegis-desktop/src-tauri, vaegis-public`).
  - `termina 0.3.3` (`MIT OR MPL-2.0`) — **Elected:** `Apache-2.0` / `MIT` (workspaces: `vaegis-desktop/src-tauri, vaegis-public`).

---

## 2. Explicit Mozilla Public License 2.0 (MPL-2.0) Notice — 6 Unmodified Tauri Crates

The `apps/vaegis-desktop` Tauri v2 Community Desktop application links the following **6 unmodified third-party Rust crates** licensed solely under **MPL-2.0** (weak file-level copyleft, compatible with Apache-2.0 distributions under MPL-2.0 Section 3.3 when unmodified):

| # | Crate | Version | License | Modification Status | Upstream Source Repository |
| ---: | :--- | :--- | :--- | :--- | :--- |
| 1 | `colored` | `3.1.1` | `MPL-2.0` | Unmodified (`crates.io` release) | https://github.com/mackwic/colored |
| 2 | `cssparser` | `0.38.0` | `MPL-2.0` | Unmodified (`crates.io` release) | https://github.com/servo/rust-cssparser |
| 3 | `cssparser-macros` | `0.7.1` | `MPL-2.0` | Unmodified (`crates.io` release) | https://github.com/servo/rust-cssparser |
| 4 | `dtoa-short` | `0.3.5` | `MPL-2.0` | Unmodified (`crates.io` release) | https://github.com/upsuper/dtoa-short |
| 5 | `option-ext` | `0.2.0` | `MPL-2.0` | Unmodified (`crates.io` release) | https://github.com/soc/option-ext.git |
| 6 | `selectors` | `0.41.0` | `MPL-2.0` | Unmodified (`crates.io` release) | https://github.com/servo/stylo |

**MPL-2.0 Source Availability Notice (Section 3.2):** VAegis makes zero modifications to the crates above. Their complete unmodified source code is available at the upstream repositories listed above, on `https://crates.io/`, and upon written request to `security@v-aegis.com`. Full license text: `https://www.mozilla.org/en-US/MPL/2.0/`.

---

## 3. Explicit CC-BY-4.0 & Unicode-3.0 Attributions

### 3.1 Creative Commons Attribution 4.0 International (`CC-BY-4.0`)

- **OSV.dev Vulnerability Advisory Corpus (`offline RAG snapshot`):** Vulnerability advisory records sourced from `https://osv.dev/` (`crates.io`, `PyPI`, `npm`, `Go`) are licensed under `CC-BY-4.0` by Google LLC and upstream OSV contributors. Verbatim license archived at [`docs/licenses/upstream/OSV-CC-BY-4.0.txt`](./docs/licenses/upstream/OSV-CC-BY-4.0.txt).

### 3.2 Unicode License v3 (`Unicode-3.0`)

The following **19 Rust crates** carry `Unicode-3.0` terms. Copyright © 1991–2026 Unicode, Inc. All rights reserved. Distributed under the Terms of Use in `https://www.unicode.org/copyright.html` and `https://spdx.org/licenses/Unicode-3.0.html`:

`icu_collections 2.4.0`, `icu_locale_core 2.4.0`, `icu_normalizer 2.4.0`, `icu_normalizer_data 2.4.0`, `icu_properties 2.4.0`, `icu_properties_data 2.4.0`, `icu_provider 2.4.0`, `litemap 0.8.3`, `potential_utf 0.1.6`, `tinystr 0.8.5`, `unicode-ident 1.0.27`, `writeable 0.6.4`, `yoke 0.8.4`, `yoke-derive 0.8.4`, `zerofrom 0.1.8`, `zerofrom-derive 0.1.8`, `zerotrie 0.2.5`, `zerovec 0.11.9`, `zerovec-derive 0.11.7`.

---

## 4. Upstream Open-Weight AI Models & Security Intelligence Feeds (Community Edition)

Verbatim upstream license texts and provenance metadata are archived in [`docs/licenses/upstream/`](./docs/licenses/upstream/README.md):

| Component / Feed | License | Archived License / Notice |
| :--- | :--- | :--- |
| `Qwen/Qwen3.5-4B` (`VAegis-4B-Looped` base), `Qwen/Qwen3-Embedding-0.6B`, `Qwen/Qwen3-Reranker-0.6B` | `Apache-2.0` | `docs/licenses/upstream/Qwen3.5-APACHE-2.0.txt` |
| `microsoft/mdeberta-v3-base` (`VAegis-Guard-mDeBERTa-v3` / `VAegis-Guard-Enterprise-NonCN-ONNX` base) | `MIT` | `docs/licenses/upstream/mDeBERTa-v3-MIT.txt` |
| MITRE ATT&CK® Enterprise STIX (`mitre-attack/attack-stix-data`) | MITRE ATT&CK® License (`© 2026 The MITRE Corporation`) | `docs/licenses/upstream/MITRE-ATTACK-LICENSE.txt` |
| OSV.dev Bulk Advisories (`crates.io`, `PyPI`, `npm`, `Go`) | `CC-BY-4.0` | `docs/licenses/upstream/OSV-CC-BY-4.0.txt` |
| FIRST EPSS Daily Scores (`first.org/epss`) | Public / Attribution Requested | `docs/licenses/upstream/FIRST-EPSS-NOTE.md` |
| NIST NVD 2.0, CISA KEV, MITRE CWE™ | US Public Domain / MITRE CWE™ Terms | `docs/licenses/upstream/README.md` |

---

## 5. License Distribution Summary

### 5.1 Rust Crates Distribution (`696` Unique Third-Party Crates)

| SPDX License Expression | Crate Count |
| :--- | ---: |
| `MIT OR Apache-2.0` | 297 |
| `MIT` | 180 |
| `Apache-2.0 OR MIT` | 54 |
| `MIT/Apache-2.0` | 28 |
| `Zlib OR Apache-2.0 OR MIT` | 20 |
| `Unicode-3.0` | 18 |
| `Apache-2.0` | 15 |
| `Unlicense OR MIT` | 9 |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 7 |
| `BSD-3-Clause` | 6 |
| `Apache-2.0/MIT` | 6 |
| `MPL-2.0` | 6 |
| `Zlib` | 4 |
| `ISC` | 4 |
| `Unlicense/MIT` | 4 |
| `Apache-2.0 OR ISC OR MIT` | 3 |
| `MIT OR Apache-2.0 OR Zlib` | 3 |
| `Apache-2.0 WITH LLVM-exception` | 2 |
| `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | 2 |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 2 |
| `MIT OR Zlib OR Apache-2.0` | 2 |
| `BSD-3-Clause OR MIT OR Apache-2.0` | 2 |
| `ISC AND (Apache-2.0 OR ISC)` | 1 |
| `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)` | 1 |
| `CC0-1.0 OR MIT-0 OR Apache-2.0` | 1 |
| `zlib-acknowledgement OR MIT` | 1 |
| `(MIT OR Apache-2.0) AND Unicode-DFS-2016` | 1 |
| `Apache-2.0 / MIT` | 1 |
| `Apache-2.0 / MIT / MPL-2.0` | 1 |
| `MIT AND BSD-3-Clause` | 1 |
| `Apache-2.0 AND ISC` | 1 |
| `MIT/BSD-3-Clause` | 1 |
| `Apache-2.0 OR BSL-1.0` | 1 |
| `MIT OR MPL-2.0` | 1 |
| `WTFPL` | 1 |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 |
| `CDLA-Permissive-2.0` | 1 |
| `MIT AND Unicode-DFS-2016` | 1 |
| `BSD-3-Clause AND BSD-2-Clause` | 1 |
| `0BSD OR MIT OR Apache-2.0` | 1 |
| `BSD-3-Clause AND MIT` | 1 |
| `BSD-3-Clause/MIT` | 1 |
| `Apache-2.0 AND MIT` | 1 |
| `BSL-1.0` | 1 |

### 5.2 JavaScript / TypeScript Packages Distribution (`26` Unique Packages)

| SPDX License Expression | Package Count |
| :--- | ---: |
| `MIT` | 18 |
| `Apache-2.0` | 2 |
| `MPL-2.0` | 2 |
| `ISC` | 2 |
| `Apache-2.0 OR MIT` | 1 |
| `BSD-3-Clause` | 1 |

---

## 6. Complete Third-Party Inventory

### 6.1 Rust Crates

| Crate | Version | License | Workspaces | Repository |
| :--- | :--- | :--- | :--- | :--- |
| `adler2` | `2.0.1` | `0BSD OR MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/oyvindln/adler2 |
| `ahash` | `0.8.17` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/tkaitchuck/ahash |
| `aho-corasick` | `1.1.5` | `Unlicense OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/BurntSushi/aho-corasick |
| `alloc-no-stdlib` | `3.0.0` | `BSD-3-Clause` | vaegis-desktop/src-tauri | https://github.com/dropbox/rust-alloc-no-stdlib |
| `alloc-stdlib` | `0.3.0` | `BSD-3-Clause` | vaegis-desktop/src-tauri | https://github.com/dropbox/rust-alloc-no-stdlib |
| `allocator-api2` | `0.2.22` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/zakarumych/allocator-api2 |
| `anes` | `0.1.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/zrzka/anes-rs |
| `anstream` | `1.0.1` | `MIT OR Apache-2.0` | vaegis-public | https://github.com/rust-cli/anstyle.git |
| `anstyle` | `1.0.15` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-cli/anstyle.git |
| `anstyle-parse` | `1.0.1` | `MIT OR Apache-2.0` | vaegis-public | https://github.com/rust-cli/anstyle.git |
| `anstyle-query` | `1.1.6` | `MIT OR Apache-2.0` | vaegis-public | https://github.com/rust-cli/anstyle.git |
| `anstyle-wincon` | `3.0.12` | `MIT OR Apache-2.0` | vaegis-public | https://github.com/rust-cli/anstyle.git |
| `anyhow` | `1.0.105` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/anyhow |
| `approx` | `0.5.1` | `Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/brendanzab/approx |
| `ar_archive_writer` | `0.5.5` | `Apache-2.0 WITH LLVM-exception` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/ar_archive_writer |
| `arbitrary-chunks` | `0.4.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/Nessex/arbitrary-chunks |
| `arc-swap` | `1.9.5` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/vorner/arc-swap |
| `async-channel` | `2.5.0` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/smol-rs/async-channel |
| `async-trait` | `0.1.92` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/async-trait |
| `atk` | `0.19.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk3-rs |
| `atk-sys` | `0.19.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk3-rs |
| `atomic-waker` | `1.1.2` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/smol-rs/atomic-waker |
| `autocfg` | `1.5.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/cuviper/autocfg |
| `aws-lc-rs` | `1.20.0` | `ISC AND (Apache-2.0 OR ISC)` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/aws/aws-lc-rs |
| `aws-lc-sys` | `0.48.0` | `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/aws/aws-lc-rs |
| `axum` | `0.8.9` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tokio-rs/axum |
| `axum-core` | `0.5.6` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tokio-rs/axum |
| `base64` | `0.13.1` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/marshallpierce/rust-base64 |
| `base64` | `0.21.7` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/marshallpierce/rust-base64 |
| `base64` | `0.22.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/marshallpierce/rust-base64 |
| `base64` | `0.23.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/marshallpierce/rust-base64 |
| `base64ct` | `1.8.3` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/RustCrypto/formats |
| `bit-set` | `0.11.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/contain-rs/bit-vec |
| `bit-set` | `0.5.3` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/contain-rs/bit-set |
| `bit-set` | `0.8.0` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/contain-rs/bit-set |
| `bit-vec` | `0.10.2` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/contain-rs/bit-vec |
| `bit-vec` | `0.6.3` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/contain-rs/bit-vec |
| `bit-vec` | `0.8.0` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/contain-rs/bit-vec |
| `bitcannon` | `0.1.0-rc.6` | `Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/huggingface/tokenizers |
| `bitflags` | `1.3.2` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/bitflags/bitflags |
| `bitflags` | `2.13.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/bitflags/bitflags |
| `bitpacking` | `0.9.3` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quickwit-oss/bitpacking |
| `bitvec` | `1.1.1` | `MIT` | vaegis-desktop/src-tauri | https://github.com/bitvecto-rs/bitvec |
| `block-buffer` | `0.10.4` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/RustCrypto/utils |
| `block-buffer` | `0.12.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/RustCrypto/utils |
| `block-pseudorand` | `0.1.2` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri |  |
| `block2` | `0.6.2` | `MIT` | vaegis-desktop/src-tauri | https://github.com/madsmtm/objc2 |
| `brotli` | `9.1.5` | `BSD-3-Clause AND MIT` | vaegis-desktop/src-tauri | https://github.com/dropbox/rust-brotli |
| `brotli-decompressor` | `6.4.2` | `BSD-3-Clause/MIT` | vaegis-desktop/src-tauri | https://github.com/dropbox/rust-brotli-decompressor |
| `bumpalo` | `3.20.4` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/fitzgen/bumpalo |
| `by_address` | `1.2.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/mbrubeck/by_address |
| `bytemuck` | `1.25.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/Lokathor/bytemuck |
| `byteorder` | `1.5.1` | `Unlicense OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/BurntSushi/byteorder |
| `bytes` | `1.12.2` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tokio-rs/bytes |
| `cairo-rs` | `0.22.11` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk-rs-core |
| `cairo-sys-rs` | `0.22.9` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk-rs-core |
| `camino` | `1.2.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/camino-rs/camino |
| `cargo-platform` | `0.3.3` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-lang/cargo |
| `cargo_metadata` | `0.23.1` | `MIT` | vaegis-desktop/src-tauri | https://github.com/oli-obk/cargo_metadata |
| `cargo_toml` | `1.0.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://gitlab.com/lib.rs/cargo_toml |
| `cast` | `0.3.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/japaric/cast.rs |
| `castaway` | `0.2.4` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/sagebind/castaway |
| `cc` | `1.14.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/cc-rs |
| `census` | `0.4.2` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quickwit-inc/census |
| `cesu8` | `1.1.0` | `Apache-2.0/MIT` | vaegis-desktop/src-tauri | https://github.com/emk/cesu8-rs |
| `cfb` | `0.14.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/mdsteele/rust-cfb |
| `cfg-expr` | `0.20.11` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/EmbarkStudios/cfg-expr |
| `cfg-if` | `1.0.5` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/cfg-if |
| `cfg_aliases` | `0.2.2` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/katharostech/cfg_aliases |
| `chacha20` | `0.10.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/RustCrypto/stream-ciphers |
| `chiapos-chacha8` | `0.1.0` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri |  |
| `ciborium` | `0.2.2` | `Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/enarx/ciborium |
| `ciborium-io` | `0.2.2` | `Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/enarx/ciborium |
| `ciborium-ll` | `0.2.2` | `Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/enarx/ciborium |
| `clap` | `4.6.10` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/clap-rs/clap |
| `clap_builder` | `4.6.10` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/clap-rs/clap |
| `clap_derive` | `4.6.9` | `MIT OR Apache-2.0` | vaegis-public | https://github.com/clap-rs/clap |
| `clap_lex` | `1.1.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/clap-rs/clap |
| `cmake` | `0.1.58` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/cmake-rs |
| `colorchoice` | `1.0.6` | `MIT OR Apache-2.0` | vaegis-public | https://github.com/rust-cli/anstyle.git |
| `colored` | `3.1.1` | `MPL-2.0` | vaegis-desktop/src-tauri | https://github.com/mackwic/colored |
| `combine` | `4.6.10` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Marwes/combine |
| `compact_str` | `0.9.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/ParkMyCar/compact_str |
| `concurrent-queue` | `2.5.0` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/smol-rs/concurrent-queue |
| `const-oid` | `0.10.3` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/RustCrypto/formats |
| `convert_case` | `0.10.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rutrum/convert-case |
| `cookie` | `0.18.4` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/SergioBenitez/cookie-rs |
| `core-foundation` | `0.10.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/servo/core-foundation-rs |
| `core-foundation-sys` | `0.8.7` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/servo/core-foundation-rs |
| `core-graphics` | `0.25.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/servo/core-foundation-rs |
| `core-graphics-types` | `0.2.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/servo/core-foundation-rs |
| `cpufeatures` | `0.2.17` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/RustCrypto/utils |
| `cpufeatures` | `0.3.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/RustCrypto/utils |
| `crc32fast` | `1.5.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/srijs/rust-crc32fast |
| `criterion` | `0.5.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/bheisler/criterion.rs |
| `criterion-plot` | `0.5.0` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/bheisler/criterion.rs |
| `critical-section` | `1.2.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-embedded/critical-section |
| `crossbeam-channel` | `0.5.17` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-deque` | `0.8.8` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-epoch` | `0.9.21` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-utils` | `0.8.23` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/crossbeam-rs/crossbeam |
| `crossterm` | `0.29.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/crossterm-rs/crossterm |
| `crossterm_winapi` | `0.9.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/crossterm-rs/crossterm-winapi |
| `crunchy` | `0.2.4` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/eira-fransham/crunchy |
| `crypto-common` | `0.1.7` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/RustCrypto/traits |
| `crypto-common` | `0.2.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/RustCrypto/traits |
| `csscolorparser` | `0.6.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/mazznoer/csscolorparser-rs |
| `cssparser` | `0.38.0` | `MPL-2.0` | vaegis-desktop/src-tauri | https://github.com/servo/rust-cssparser |
| `cssparser-macros` | `0.7.1` | `MPL-2.0` | vaegis-desktop/src-tauri | https://github.com/servo/rust-cssparser |
| `ctor` | `1.0.14` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/mmastrac/linktime |
| `darling` | `0.24.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/TedDriggs/darling |
| `darling_core` | `0.24.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/TedDriggs/darling |
| `darling_macro` | `0.24.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/TedDriggs/darling |
| `dary_heap` | `0.3.9` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/hanmertens/dary_heap |
| `dbus` | `0.9.12` | `Apache-2.0/MIT` | vaegis-desktop/src-tauri | https://github.com/diwic/dbus-rs |
| `deltae` | `0.3.2` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://gitlab.com/ryanobeirne/deltae.git |
| `der` | `0.8.3` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/RustCrypto/formats |
| `deranged` | `0.5.9` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/jhpratt/deranged |
| `derive_more` | `2.1.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/JelteF/derive_more |
| `derive_more-impl` | `2.1.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/JelteF/derive_more |
| `digest` | `0.10.7` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/RustCrypto/traits |
| `digest` | `0.11.3` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/RustCrypto/traits |
| `dirs` | `7.0.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://codeberg.org/dirs/dirs-rs |
| `dirs-sys` | `0.5.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/dirs-dev/dirs-sys-rs |
| `dispatch2` | `0.3.1` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/madsmtm/objc2 |
| `displaydoc` | `0.2.7` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/yaahc/displaydoc |
| `dlopen2` | `0.8.2` | `MIT` | vaegis-desktop/src-tauri | https://github.com/OpenByteDev/dlopen2 |
| `dlopen2_derive` | `0.4.3` | `MIT` | vaegis-desktop/src-tauri | https://github.com/OpenByteDev/dlopen2 |
| `document-features` | `0.2.12` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/slint-ui/document-features |
| `dom_query` | `0.30.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/niklak/dom_query |
| `downcast-rs` | `1.2.1` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/marcianx/downcast-rs |
| `dpi` | `0.1.2` | `Apache-2.0 AND MIT` | vaegis-desktop/src-tauri | https://github.com/rust-windowing/winit |
| `dtoa` | `1.0.11` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/dtolnay/dtoa |
| `dtoa-short` | `0.3.5` | `MPL-2.0` | vaegis-desktop/src-tauri | https://github.com/upsuper/dtoa-short |
| `dunce` | `1.0.5` | `CC0-1.0 OR MIT-0 OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://gitlab.com/kornelski/dunce |
| `dyn-clone` | `1.0.20` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/dtolnay/dyn-clone |
| `either` | `1.19.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rayon-rs/either |
| `embed-resource` | `3.0.12` | `MIT` | vaegis-desktop/src-tauri | https://github.com/nabijaczleweli/rust-embed-resource |
| `embed_plist` | `1.2.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/nvzqz/embed-plist-rs |
| `equivalent` | `1.0.3` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/indexmap-rs/equivalent |
| `erased-serde` | `0.4.11` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/dtolnay/erased-serde |
| `errno` | `0.3.15` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/lambda-fairy/rust-errno |
| `euclid` | `0.22.14` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/servo/euclid |
| `event-listener` | `5.4.2` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/smol-rs/event-listener |
| `event-listener-strategy` | `0.5.4` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/smol-rs/event-listener-strategy |
| `fancy-regex` | `0.11.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/fancy-regex/fancy-regex |
| `fancy-regex` | `0.19.2` | `MIT` | vaegis-desktop/src-tauri | https://github.com/fancy-regex/fancy-regex |
| `fastdivide` | `0.4.2` | `zlib-acknowledgement OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/fulmicoton/fastdivide |
| `fastrand` | `2.5.0` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/smol-rs/fastrand |
| `fdeflate` | `0.3.7` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/image-rs/fdeflate |
| `field-offset` | `0.3.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/Diggsey/rust-field-offset |
| `filedescriptor` | `0.8.3` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wezterm/wezterm |
| `find-msvc-tools` | `0.1.18` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/cc-rs |
| `finl_unicode` | `1.5.1` | `(MIT OR Apache-2.0) AND Unicode-DFS-2016` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dahosek/finl_unicode |
| `fixedbitset` | `0.4.2` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/petgraph/fixedbitset |
| `flate2` | `1.1.11` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/flate2-rs |
| `fnv` | `1.0.7` | `Apache-2.0 / MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/servo/rust-fnv |
| `foldhash` | `0.1.5` | `Zlib` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/orlp/foldhash |
| `foldhash` | `0.2.0` | `Zlib` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/orlp/foldhash |
| `foreign-types` | `0.3.2` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/sfackler/foreign-types |
| `foreign-types` | `0.5.0` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/sfackler/foreign-types |
| `foreign-types-macros` | `0.2.4` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/sfackler/foreign-types |
| `foreign-types-shared` | `0.1.1` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/sfackler/foreign-types |
| `foreign-types-shared` | `0.3.1` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/sfackler/foreign-types |
| `form_urlencoded` | `1.2.3` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/servo/rust-url |
| `fs4` | `0.8.4` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/al8n/fs4-rs |
| `funty` | `2.0.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/myrrlyn/funty |
| `futures-channel` | `0.3.34` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/futures-rs |
| `futures-core` | `0.3.34` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/futures-rs |
| `futures-executor` | `0.3.34` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-lang/futures-rs |
| `futures-io` | `0.3.34` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-lang/futures-rs |
| `futures-macro` | `0.3.34` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-lang/futures-rs |
| `futures-sink` | `0.3.34` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/futures-rs |
| `futures-task` | `0.3.34` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/futures-rs |
| `futures-util` | `0.3.34` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/futures-rs |
| `fxhash` | `0.2.1` | `Apache-2.0/MIT` | vaegis-desktop/src-tauri | https://github.com/cbreeden/fxhash |
| `gdk` | `0.19.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk3-rs |
| `gdk-pixbuf` | `0.22.11` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk-rs-core |
| `gdk-pixbuf-sys` | `0.22.9` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk-rs-core |
| `gdk-sys` | `0.19.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk3-rs |
| `gdkwayland-sys` | `0.19.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk3-rs |
| `gdkx11` | `0.19.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk3-rs |
| `gdkx11-sys` | `0.19.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk3-rs |
| `generic-array` | `0.14.7` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/fizyk20/generic-array.git |
| `getrandom` | `0.2.17` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-random/getrandom |
| `getrandom` | `0.3.4` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-random/getrandom |
| `getrandom` | `0.4.4` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-random/getrandom |
| `gio` | `0.22.11` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk-rs-core |
| `gio-sys` | `0.22.11` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk-rs-core |
| `glib` | `0.22.11` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk-rs-core |
| `glib-macros` | `0.22.11` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk-rs-core |
| `glib-sys` | `0.22.11` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk-rs-core |
| `glob` | `0.3.4` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-lang/glob |
| `gobject-sys` | `0.22.9` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk-rs-core |
| `gtk` | `0.19.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk3-rs |
| `gtk-sys` | `0.19.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk3-rs |
| `gtk3-macros` | `0.19.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk3-rs |
| `h2` | `0.4.21` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/hyperium/h2 |
| `half` | `2.7.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/VoidStarKat/half-rs |
| `hashbrown` | `0.15.5` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/hashbrown |
| `hashbrown` | `0.16.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-lang/hashbrown |
| `hashbrown` | `0.17.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/hashbrown |
| `heck` | `0.5.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/withoutboats/heck |
| `hermit-abi` | `0.5.3` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/hermit-os/hermit-rs |
| `hex` | `0.4.3` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/KokaKiwi/rust-hex |
| `hifijson` | `0.5.1` | `MIT` | vaegis-desktop/src-tauri | https://github.com/01mf02/hifijson |
| `hmac-sha256` | `1.1.16` | `ISC` | vaegis-desktop/src-tauri | https://github.com/jedisct1/rust-hmac-sha256 |
| `html5ever` | `0.40.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/servo/html5ever |
| `htmlescape` | `0.3.1` | `Apache-2.0 / MIT / MPL-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/veddan/rust-htmlescape |
| `http` | `1.6.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/hyperium/http |
| `http-body` | `1.1.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/hyperium/http-body |
| `http-body-util` | `0.1.5` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/hyperium/http-body |
| `httparse` | `1.10.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/seanmonstar/httparse |
| `httpdate` | `1.0.3` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/pyfisch/httpdate |
| `hybrid-array` | `0.4.16` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/RustCrypto/hybrid-array |
| `hyper` | `1.13.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/hyperium/hyper |
| `hyper-rustls` | `0.27.10` | `Apache-2.0 OR ISC OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rustls/hyper-rustls |
| `hyper-util` | `0.1.22` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/hyperium/hyper-util |
| `ico` | `0.6.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/mdsteele/rust-ico |
| `icu_collections` | `2.4.0` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `icu_locale_core` | `2.4.0` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `icu_normalizer` | `2.4.0` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `icu_normalizer_data` | `2.4.0` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `icu_properties` | `2.4.0` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `icu_properties_data` | `2.4.0` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `icu_provider` | `2.4.0` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `ident_case` | `1.0.1` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/TedDriggs/ident_case |
| `idna` | `1.1.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/servo/rust-url/ |
| `idna_adapter` | `1.2.2` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/hsivonen/idna_adapter |
| `indexmap` | `2.15.0` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/indexmap-rs/indexmap |
| `indoc` | `2.0.8` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/indoc |
| `infer` | `0.22.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/bojand/infer |
| `instability` | `0.3.14` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/ratatui/instability |
| `instant` | `0.1.13` | `BSD-3-Clause` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/sebcrozet/instant |
| `ipnet` | `2.12.3` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/krisprice/ipnet |
| `is-terminal` | `0.4.17` | `MIT` | vaegis-desktop/src-tauri | https://github.com/sunfishcode/is-terminal |
| `is_terminal_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | vaegis-public | https://github.com/polyfill-rs/is_terminal_polyfill |
| `itertools` | `0.10.5` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-itertools/itertools |
| `itertools` | `0.12.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-itertools/itertools |
| `itertools` | `0.14.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-itertools/itertools |
| `itertools` | `0.15.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-itertools/itertools |
| `itoa` | `1.0.19` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/itoa |
| `javascriptcore-rs` | `2.1.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/javascriptcore-rs |
| `javascriptcore-rs-sys` | `2.1.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/javascriptcore-rs |
| `jiff` | `1.1.1` | `Unlicense OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/BurntSushi/jiff |
| `jiff-core` | `1.1.1` | `Unlicense OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/BurntSushi/jiff |
| `jiff-static` | `1.1.1` | `Unlicense OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/BurntSushi/jiff |
| `jiff-tzdb` | `1.0.0` | `Unlicense OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/BurntSushi/jiff |
| `jiff-tzdb-platform` | `1.0.0` | `Unlicense OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/BurntSushi/jiff |
| `jni` | `0.21.1` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/jni-rs/jni-rs |
| `jni` | `0.22.4` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/jni-rs/jni-rs |
| `jni-macros` | `0.22.4` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/jni-rs/jni-rs |
| `jni-sys` | `0.3.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/jni-rs/jni-sys |
| `jni-sys` | `0.4.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/jni-rs/jni-sys |
| `jni-sys-macros` | `0.4.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/jni-rs/jni-sys |
| `jobserver` | `0.1.35` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/jobserver-rs |
| `js-sys` | `0.3.107` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/js-sys |
| `json-patch` | `5.0.0` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/idubrov/json-patch |
| `jsonptr` | `0.8.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/chanced/jsonptr |
| `kasuari` | `0.4.13` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/ratatui/kasuari |
| `keyboard-types` | `0.8.3` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-windowing/keyboard-types |
| `lab` | `0.11.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/TooManyBees/lab |
| `lazy_static` | `1.5.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang-nursery/lazy-static.rs |
| `levenshtein_automata` | `0.2.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tantivy-search/levenshtein-automata |
| `libappindicator` | `0.10.0` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri |  |
| `libappindicator-sys` | `0.10.0` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri |  |
| `libc` | `0.2.191` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/libc |
| `libdbus-sys` | `0.2.7` | `Apache-2.0/MIT` | vaegis-desktop/src-tauri | https://github.com/diwic/dbus-rs |
| `libloading` | `0.9.1` | `ISC` | vaegis-desktop/src-tauri | https://github.com/nagisa/rust_libloading/ |
| `libm` | `0.2.16` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/compiler-builtins |
| `libredox` | `0.1.25` | `MIT` | vaegis-desktop/src-tauri | https://gitlab.redox-os.org/redox-os/libredox.git |
| `line-clipping` | `0.3.8` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/ratatui/line-clipping |
| `link-section` | `0.19.4` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/mmastrac/linktime |
| `linux-raw-sys` | `0.12.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/sunfishcode/linux-raw-sys |
| `linux-raw-sys` | `0.4.15` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/sunfishcode/linux-raw-sys |
| `litemap` | `0.8.3` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `litrs` | `1.1.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/LukasKalbertodt/litrs |
| `lock_api` | `0.4.14` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Amanieu/parking_lot |
| `log` | `0.4.35` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/log |
| `lru` | `0.12.5` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/jeromefroe/lru-rs.git |
| `lru` | `0.18.5` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/jeromefroe/lru-rs.git |
| `lru-slab` | `0.1.3` | `MIT OR Apache-2.0 OR Zlib` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Ralith/lru-slab |
| `lz4_flex` | `0.11.7` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/pseitz/lz4_flex |
| `lzma-rust2` | `0.15.8` | `Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/hasenbanck/lzma-rust2/ |
| `mac_address` | `1.2.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/repnop/mac_address |
| `markup5ever` | `0.40.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/servo/html5ever |
| `matchers` | `0.2.0` | `MIT` | vaegis-public | https://github.com/hawkw/matchers |
| `matchit` | `0.8.4` | `MIT AND BSD-3-Clause` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/ibraheemdev/matchit |
| `matrixmultiply` | `0.3.11` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/bluss/matrixmultiply/ |
| `measure_time` | `0.8.3` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/PSeitz/rust_measure_time |
| `mem_dbg` | `0.4.4` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/zommiommy/mem_dbg-rs |
| `mem_dbg-derive` | `0.3.4` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/zommiommy/mem_dbg-rs |
| `memchr` | `2.8.4` | `Unlicense OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/BurntSushi/memchr |
| `memmap2` | `0.9.12` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/RazrFalcon/memmap2-rs |
| `memmem` | `0.1.1` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | http://github.com/jneem/memmem |
| `memoffset` | `0.9.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Gilnaa/memoffset |
| `mime` | `0.3.18` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/hyperium/mime |
| `minimal-lexical` | `0.2.1` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Alexhuszagh/minimal-lexical |
| `miniz_oxide` | `0.8.9` | `MIT OR Zlib OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide |
| `miniz_oxide` | `0.9.1` | `MIT OR Zlib OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide |
| `mio` | `1.2.6` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tokio-rs/mio |
| `muda` | `0.22.2` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/muda |
| `murmurhash32` | `0.3.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quickwit-inc/murmurhash32 |
| `nanorand` | `0.6.1` | `Zlib` | vaegis-desktop/src-tauri | https://github.com/Absolucy/nanorand-rs |
| `native-tls` | `0.2.18` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-native-tls/rust-native-tls |
| `ndarray` | `0.17.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-ndarray/ndarray |
| `ndk` | `0.9.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-mobile/ndk |
| `ndk-context` | `0.1.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-windowing/android-ndk-rs |
| `ndk-sys` | `0.6.0+11769913` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-mobile/ndk |
| `new_debug_unreachable` | `1.0.6` | `MIT` | vaegis-desktop/src-tauri | https://github.com/mbrubeck/rust-debug-unreachable |
| `nix` | `0.29.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/nix-rust/nix |
| `nix` | `0.32.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/nix-rust/nix |
| `nom` | `7.1.3` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Geal/nom |
| `ntapi` | `0.4.3` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/MSxDOS/ntapi |
| `nu-ansi-term` | `0.50.3` | `MIT` | vaegis-public | https://github.com/nushell/nu-ansi-term |
| `num-complex` | `0.4.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-num/num-complex |
| `num-conv` | `0.2.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/jhpratt/num-conv |
| `num-derive` | `0.4.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-num/num-derive |
| `num-integer` | `0.1.47` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-num/num-integer |
| `num-traits` | `0.2.19` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-num/num-traits |
| `num_cpus` | `1.17.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/seanmonstar/num_cpus |
| `num_enum` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/illicitonion/num_enum |
| `num_enum_derive` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/illicitonion/num_enum |
| `num_threads` | `0.1.8` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/jhpratt/num_threads |
| `objc2` | `0.6.5` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/madsmtm/objc2 |
| `objc2-app-kit` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/madsmtm/objc2 |
| `objc2-cloud-kit` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/madsmtm/objc2 |
| `objc2-core-data` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/madsmtm/objc2 |
| `objc2-core-foundation` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/madsmtm/objc2 |
| `objc2-core-graphics` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/madsmtm/objc2 |
| `objc2-core-image` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/madsmtm/objc2 |
| `objc2-core-location` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/madsmtm/objc2 |
| `objc2-core-text` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/madsmtm/objc2 |
| `objc2-encode` | `4.1.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/madsmtm/objc2 |
| `objc2-exception-helper` | `0.1.1` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/madsmtm/objc2 |
| `objc2-foundation` | `0.3.2` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/madsmtm/objc2 |
| `objc2-io-kit` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/madsmtm/objc2 |
| `objc2-io-surface` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/madsmtm/objc2 |
| `objc2-open-directory` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/madsmtm/objc2 |
| `objc2-quartz-core` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/madsmtm/objc2 |
| `objc2-ui-kit` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/madsmtm/objc2 |
| `objc2-user-notifications` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/madsmtm/objc2 |
| `objc2-web-kit` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/madsmtm/objc2 |
| `object` | `0.39.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/gimli-rs/object |
| `once_cell` | `1.21.4` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/matklad/once_cell |
| `once_cell_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | vaegis-public | https://github.com/polyfill-rs/once_cell_polyfill |
| `oneshot` | `0.1.13` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/faern/oneshot |
| `oorandom` | `11.1.5` | `MIT` | vaegis-desktop/src-tauri | https://hg.sr.ht/~icefox/oorandom |
| `openssl` | `0.10.82` | `Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-openssl/rust-openssl |
| `openssl-macros` | `0.1.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-openssl/rust-openssl |
| `openssl-probe` | `0.2.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rustls/openssl-probe |
| `openssl-sys` | `0.9.118` | `MIT` | vaegis-desktop/src-tauri | https://github.com/rust-openssl/rust-openssl |
| `option-ext` | `0.2.0` | `MPL-2.0` | vaegis-desktop/src-tauri | https://github.com/soc/option-ext.git |
| `ordered-float` | `4.6.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/reem/rust-ordered-float |
| `ort` | `2.0.0-rc.15` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/pykeio/ort |
| `ort-sys` | `2.0.0-rc.15` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/pykeio/ort |
| `ownedbytes` | `0.7.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quickwit-oss/tantivy |
| `palette` | `0.7.7` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Ogeon/palette |
| `palette_derive` | `0.7.7` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Ogeon/palette |
| `palette_math` | `0.7.7` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Ogeon/palette |
| `pango` | `0.22.9` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk-rs-core |
| `pango-sys` | `0.22.11` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gtk-rs/gtk-rs-core |
| `parking` | `2.2.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/smol-rs/parking |
| `parking_lot` | `0.12.5` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Amanieu/parking_lot |
| `parking_lot_core` | `0.9.12` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Amanieu/parking_lot |
| `partition` | `0.1.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/llogiq/partition |
| `pem-rfc7468` | `1.0.0` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/RustCrypto/formats |
| `percent-encoding` | `2.3.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/servo/rust-url/ |
| `pest` | `2.9.7` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/pest-parser/pest |
| `pest_derive` | `2.9.7` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/pest-parser/pest |
| `pest_generator` | `2.9.7` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/pest-parser/pest |
| `pest_meta` | `2.9.7` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/pest-parser/pest |
| `pest_stack_guard` | `1.0.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/pest-parser/pest_stack_guard |
| `phf` | `0.11.3` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-phf/rust-phf |
| `phf` | `0.14.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/rust-phf/rust-phf |
| `phf_codegen` | `0.11.3` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-phf/rust-phf |
| `phf_codegen` | `0.14.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/rust-phf/rust-phf |
| `phf_generator` | `0.11.3` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-phf/rust-phf |
| `phf_generator` | `0.14.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/rust-phf/rust-phf |
| `phf_macros` | `0.11.3` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-phf/rust-phf |
| `phf_macros` | `0.14.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/rust-phf/rust-phf |
| `phf_shared` | `0.11.3` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-phf/rust-phf |
| `phf_shared` | `0.14.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/rust-phf/rust-phf |
| `pin-project-lite` | `0.2.19` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/taiki-e/pin-project-lite |
| `pkg-config` | `0.3.34` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/pkg-config-rs |
| `plist` | `1.10.5` | `MIT` | vaegis-desktop/src-tauri | https://github.com/ebarnard/rust-plist/ |
| `plotters` | `0.3.7` | `MIT` | vaegis-desktop/src-tauri | https://github.com/plotters-rs/plotters |
| `plotters-backend` | `0.3.7` | `MIT` | vaegis-desktop/src-tauri | https://github.com/plotters-rs/plotters |
| `plotters-svg` | `0.3.7` | `MIT` | vaegis-desktop/src-tauri | https://github.com/plotters-rs/plotters.git |
| `png` | `0.18.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/image-rs/image-png |
| `portable-atomic` | `1.15.0` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/taiki-e/portable-atomic |
| `portable-atomic-util` | `0.2.8` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/taiki-e/portable-atomic-util |
| `potential_utf` | `0.1.6` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `powerfmt` | `0.2.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/jhpratt/powerfmt |
| `ppv-lite86` | `0.2.21` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/cryptocorrosion/cryptocorrosion |
| `precomputed-hash` | `0.1.1` | `MIT` | vaegis-desktop/src-tauri | https://github.com/emilio/precomputed-hash |
| `prefetch-index` | `0.2.1` | `MIT` | vaegis-desktop/src-tauri | https://github.com/RagnarGrootKoerkamp/prefetch-index |
| `proc-macro-crate` | `3.5.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/bkchr/proc-macro-crate |
| `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/proc-macro2 |
| `psm` | `0.1.32` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/stacker/ |
| `ptr_hash` | `2.1.5` | `MIT` | vaegis-desktop/src-tauri | https://github.com/RagnarGrootKoerkamp/ptrhash |
| `quick-xml` | `0.42.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/tafia/quick-xml |
| `quinn` | `0.11.12` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quinn-rs/quinn |
| `quinn-proto` | `0.11.19` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quinn-rs/quinn |
| `quinn-udp` | `0.5.16` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quinn-rs/quinn |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/quote |
| `r-efi` | `5.3.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/r-efi/r-efi |
| `r-efi` | `7.2.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/r-efi/r-efi |
| `radium` | `0.7.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/bitvecto-rs/radium |
| `rand` | `0.10.5` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-random/rand |
| `rand` | `0.8.8` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-random/rand |
| `rand_chacha` | `0.10.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-random/rand |
| `rand_chacha` | `0.3.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-random/rand |
| `rand_core` | `0.10.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-random/rand_core |
| `rand_core` | `0.6.4` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-random/rand |
| `rand_distr` | `0.4.3` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-random/rand |
| `rand_pcg` | `0.10.3` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-random/rngs |
| `ratatui` | `0.30.2` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/ratatui/ratatui |
| `ratatui-core` | `0.1.2` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/ratatui/ratatui |
| `ratatui-crossterm` | `0.1.2` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/ratatui/ratatui |
| `ratatui-macros` | `0.7.2` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/ratatui/ratatui |
| `ratatui-termina` | `0.1.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/ratatui/ratatui |
| `ratatui-termwiz` | `0.1.2` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/ratatui/ratatui |
| `ratatui-widgets` | `0.3.2` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/ratatui/ratatui |
| `raw-window-handle` | `0.6.2` | `MIT OR Apache-2.0 OR Zlib` | vaegis-desktop/src-tauri | https://github.com/rust-windowing/raw-window-handle |
| `rawpointer` | `0.2.1` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/bluss/rawpointer/ |
| `rayon` | `1.12.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rayon-rs/rayon |
| `rayon-core` | `1.13.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rayon-rs/rayon |
| `rdst` | `0.20.14` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/Nessex/rdst |
| `redox_syscall` | `0.5.18` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://gitlab.redox-os.org/redox-os/syscall |
| `redox_users` | `0.5.3` | `MIT` | vaegis-desktop/src-tauri | https://gitlab.redox-os.org/redox-os/users |
| `regex` | `1.13.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/regex |
| `regex-automata` | `0.4.19` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/regex |
| `regex-syntax` | `0.8.12` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/regex |
| `reqwest` | `0.13.5` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/seanmonstar/reqwest |
| `ring` | `0.17.14` | `Apache-2.0 AND ISC` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/briansmith/ring |
| `rust-stemmers` | `1.2.0` | `MIT/BSD-3-Clause` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/CurrySoftware/rust-stemmers |
| `rustc-hash` | `1.1.0` | `Apache-2.0/MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang-nursery/rustc-hash |
| `rustc-hash` | `2.1.4` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/rustc-hash |
| `rustc_version` | `0.4.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/djc/rustc-version-rs |
| `rustix` | `0.38.44` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/bytecodealliance/rustix |
| `rustix` | `1.1.6` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/bytecodealliance/rustix |
| `rustls` | `0.23.49` | `Apache-2.0 OR ISC OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rustls/rustls |
| `rustls-native-certs` | `0.8.5` | `Apache-2.0 OR ISC OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rustls/rustls-native-certs |
| `rustls-pki-types` | `1.16.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rustls/pki-types |
| `rustls-platform-verifier` | `0.7.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rustls/rustls-platform-verifier |
| `rustls-platform-verifier-android` | `0.2.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rustls/rustls-platform-verifier |
| `rustls-webpki` | `0.103.17` | `ISC` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rustls/webpki |
| `rustversion` | `1.0.23` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/rustversion |
| `ryu` | `1.0.23` | `Apache-2.0 OR BSL-1.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/ryu |
| `same-file` | `1.0.6` | `Unlicense/MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/BurntSushi/same-file |
| `schannel` | `0.1.31` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/steffengy/schannel-rs |
| `schemars` | `0.8.22` | `MIT` | vaegis-desktop/src-tauri | https://github.com/GREsau/schemars |
| `schemars_derive` | `0.8.22` | `MIT` | vaegis-desktop/src-tauri | https://github.com/GREsau/schemars |
| `scopeguard` | `1.2.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/bluss/scopeguard |
| `security-framework` | `3.7.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/kornelski/rust-security-framework |
| `security-framework-sys` | `2.17.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/kornelski/rust-security-framework |
| `selectors` | `0.41.0` | `MPL-2.0` | vaegis-desktop/src-tauri | https://github.com/servo/stylo |
| `semver` | `1.0.28` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/semver |
| `serde` | `1.0.230` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/serde-rs/serde |
| `serde-untagged` | `0.1.9` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/dtolnay/serde-untagged |
| `serde_core` | `1.0.230` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/serde-rs/serde |
| `serde_derive` | `1.0.230` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/serde-rs/serde |
| `serde_derive_internals` | `0.29.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/serde-rs/serde |
| `serde_json` | `1.0.157` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/serde-rs/json |
| `serde_path_to_error` | `0.1.20` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/path-to-error |
| `serde_repr` | `0.1.21` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/dtolnay/serde-repr |
| `serde_spanned` | `1.1.3` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/toml-rs/toml |
| `serde_urlencoded` | `0.7.1` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/nox/serde_urlencoded |
| `serde_with` | `3.25.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/jonasbb/serde_with/ |
| `serde_with_macros` | `3.25.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/jonasbb/serde_with/ |
| `serialize-to-javascript` | `0.1.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/chippers/serialize-to-javascript |
| `serialize-to-javascript-impl` | `0.1.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/chippers/serialize-to-javascript |
| `servo_arc` | `0.5.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/servo/stylo |
| `sha2` | `0.10.9` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/RustCrypto/hashes |
| `sha2` | `0.11.3` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/RustCrypto/hashes |
| `sharded-slab` | `0.1.7` | `MIT` | vaegis-public | https://github.com/hawkw/sharded-slab |
| `shlex` | `2.0.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/comex/rust-shlex |
| `signal-hook` | `0.3.18` | `Apache-2.0/MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/vorner/signal-hook |
| `signal-hook-mio` | `0.2.5` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/vorner/signal-hook |
| `signal-hook-registry` | `1.4.9` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/vorner/signal-hook |
| `simd-adler32` | `0.3.10` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/mcountryman/simd-adler32 |
| `simd_cesu8` | `1.2.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/seancroach/simd_cesu8 |
| `simdutf8` | `0.1.5` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rusticstuff/simdutf8 |
| `siphasher` | `1.0.5` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/jedisct1/rust-siphash |
| `sketches-ddsketch` | `0.2.2` | `Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/mheffner/rust-sketches-ddsketch |
| `slab` | `0.4.12` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tokio-rs/slab |
| `smallvec` | `1.16.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/smallvec/smallvec |
| `socket2` | `0.6.6` | `MIT OR Apache-2.0` | vaegis-public | https://github.com/rust-lang/socket2 |
| `socket2` | `0.6.7` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/rust-lang/socket2 |
| `soup3` | `0.9.0` | `MIT` | vaegis-desktop/src-tauri | https://gitlab.gnome.org/World/Rust/soup3-rs |
| `soup3-sys` | `0.9.0` | `MIT` | vaegis-desktop/src-tauri | https://gitlab.gnome.org/World/Rust/soup3-rs |
| `spm_precompiled` | `0.1.4` | `Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/huggingface/spm_precompiled |
| `stable_deref_trait` | `1.2.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/storyyeller/stable_deref_trait |
| `stacker` | `0.1.25` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rust-lang/stacker |
| `static_assertions` | `1.1.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/nvzqz/static-assertions-rs |
| `static_vcruntime` | `3.0.0` | `MIT OR Apache-2.0 OR Zlib` | vaegis-desktop/src-tauri | https://github.com/ChrisDenton/static_vcruntime |
| `string_cache` | `0.11.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/servo/string-cache |
| `string_cache_codegen` | `0.11.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/servo/string-cache |
| `strsim` | `0.11.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rapidfuzz/strsim-rs |
| `strum` | `0.28.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Peternator7/strum |
| `strum_macros` | `0.28.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Peternator7/strum |
| `subtle` | `2.6.1` | `BSD-3-Clause` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dalek-cryptography/subtle |
| `swift-rs` | `1.0.9` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/Brendonovich/swift-rs |
| `syn` | `1.0.109` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/syn |
| `syn` | `2.0.119` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/syn |
| `syn` | `3.0.10` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/syn |
| `sync_wrapper` | `1.0.3` | `Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Actyx/sync_wrapper |
| `synstructure` | `0.14.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/mystor/synstructure |
| `sysinfo` | `0.40.5` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/GuillaumeGomez/sysinfo |
| `system-deps` | `7.0.8` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/gdesmott/system-deps |
| `system-deps` | `9.0.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/gdesmott/system-deps |
| `tantivy` | `0.22.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quickwit-oss/tantivy |
| `tantivy-bitpacker` | `0.6.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quickwit-oss/tantivy |
| `tantivy-columnar` | `0.3.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quickwit-oss/tantivy |
| `tantivy-common` | `0.7.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quickwit-oss/tantivy |
| `tantivy-fst` | `0.5.0` | `Unlicense/MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quickwit-inc/fst |
| `tantivy-query-grammar` | `0.22.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quickwit-oss/tantivy |
| `tantivy-sstable` | `0.3.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quickwit-oss/tantivy |
| `tantivy-stacker` | `0.3.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quickwit-oss/tantivy |
| `tantivy-tokenizer-api` | `0.3.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/quickwit-oss/tantivy |
| `tao` | `0.38.0` | `Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/tao |
| `tao-macros` | `0.1.4` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/tao |
| `tap` | `1.0.1` | `MIT` | vaegis-desktop/src-tauri | https://github.com/myrrlyn/tap |
| `target-lexicon` | `0.13.5` | `Apache-2.0 WITH LLVM-exception` | vaegis-desktop/src-tauri | https://github.com/bytecodealliance/target-lexicon |
| `tauri` | `2.13.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/tauri |
| `tauri-build` | `2.8.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/tauri |
| `tauri-codegen` | `2.8.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/tauri |
| `tauri-macros` | `2.8.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/tauri |
| `tauri-runtime` | `2.13.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/tauri |
| `tauri-runtime-wry` | `2.14.0` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/tauri |
| `tauri-utils` | `2.11.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/tauri |
| `tauri-winres` | `0.3.7` | `MIT` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/winres |
| `tempfile` | `3.27.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Stebalien/tempfile |
| `tendril` | `0.5.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/servo/html5ever |
| `termina` | `0.3.3` | `MIT OR MPL-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/helix-editor/termina |
| `terminfo` | `0.9.0` | `WTFPL` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/meh/rust-terminfo |
| `termios` | `0.3.3` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dcuddeback/termios-rs |
| `termwiz` | `0.23.3` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wezterm/wezterm |
| `thiserror` | `1.0.69` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/thiserror |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/thiserror |
| `thiserror-impl` | `1.0.69` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/thiserror |
| `thiserror-impl` | `2.0.21` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/thiserror |
| `thread_local` | `1.1.10` | `MIT OR Apache-2.0` | vaegis-public | https://github.com/Amanieu/thread_local-rs |
| `tikv-jemalloc-sys` | `0.5.4+5.3.0-patched` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/tikv/jemallocator |
| `tikv-jemallocator` | `0.5.4` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/tikv/jemallocator |
| `time` | `0.3.55` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/time-rs/time |
| `time-core` | `0.1.9` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/time-rs/time |
| `time-macros` | `0.2.32` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/time-rs/time |
| `tinystr` | `0.8.5` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `tinytemplate` | `1.2.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/bheisler/TinyTemplate |
| `tinyvec` | `1.13.3` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Lokathor/tinyvec |
| `tk-convert` | `0.1.0-rc.6` | `Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/huggingface/tokenizers |
| `tk-encode` | `0.1.0-rc.6` | `Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/huggingface/tokenizers |
| `tk-serialize` | `0.1.0-rc.6` | `Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/huggingface/tokenizers |
| `tokenizers` | `1.0.0-rc.6` | `Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/huggingface/tokenizers |
| `tokio` | `1.54.2` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tokio-rs/tokio |
| `tokio-macros` | `2.7.2` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tokio-rs/tokio |
| `tokio-rustls` | `0.26.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rustls/tokio-rustls |
| `tokio-util` | `0.7.20` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tokio-rs/tokio |
| `toml` | `1.2.3+spec-1.1.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/toml-rs/toml |
| `toml_datetime` | `1.1.3+spec-1.1.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/toml-rs/toml |
| `toml_edit` | `0.25.21+spec-1.1.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/toml-rs/toml |
| `toml_parser` | `1.1.7+spec-1.1.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/toml-rs/toml |
| `toml_writer` | `1.2.0+spec-1.1.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/toml-rs/toml |
| `tower` | `0.5.3` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tower-rs/tower |
| `tower-http` | `0.6.11` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tower-rs/tower-http |
| `tower-layer` | `0.3.3` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tower-rs/tower |
| `tower-service` | `0.3.3` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tower-rs/tower |
| `tracing` | `0.1.44` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tokio-rs/tracing |
| `tracing-attributes` | `0.1.32` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tokio-rs/tracing |
| `tracing-core` | `0.1.37` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/tokio-rs/tracing |
| `tracing-log` | `0.2.0` | `MIT` | vaegis-public | https://github.com/tokio-rs/tracing |
| `tracing-subscriber` | `0.3.23` | `MIT` | vaegis-public | https://github.com/tokio-rs/tracing |
| `tray-icon` | `0.27.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/tray-icon |
| `try-lock` | `0.2.5` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/seanmonstar/try-lock |
| `typeid` | `1.0.3` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/dtolnay/typeid |
| `typenum` | `1.20.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/paholg/typenum |
| `ucd-trie` | `0.1.8` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/BurntSushi/ucd-generate |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/unicode-ident |
| `unicode-normalization` | `0.1.25` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/unicode-rs/unicode-normalization |
| `unicode-segmentation` | `1.14.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-rs/unicode-segmentation |
| `unicode-truncate` | `2.0.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/Aetf/unicode-truncate |
| `unicode-width` | `0.2.0` | `MIT OR Apache-2.0` | vaegis-public | https://github.com/unicode-rs/unicode-width |
| `unicode-width` | `0.2.3` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/unicode-rs/unicode-width |
| `unicode_categories` | `0.1.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/swgillespie/unicode-categories |
| `untrusted` | `0.9.0` | `ISC` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/briansmith/untrusted |
| `ureq` | `3.6.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/algesten/ureq |
| `ureq-proto` | `0.7.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/algesten/ureq-proto |
| `url` | `2.5.9` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/servo/rust-url |
| `urlpattern` | `0.6.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/denoland/rust-urlpattern |
| `utf8-ranges` | `1.0.5` | `Unlicense/MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/BurntSushi/utf8-ranges |
| `utf8-zero` | `0.8.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/algesten/utf8-zero |
| `utf8_iter` | `1.1.0` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/hsivonen/utf8_iter |
| `utf8parse` | `0.2.2` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/alacritty/vte |
| `utf_types` | `1.0.0` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/hsivonen/utf_types |
| `uuid` | `1.29.3` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/uuid-rs/uuid |
| `valuable` | `0.1.1` | `MIT` | vaegis-public | https://github.com/tokio-rs/valuable |
| `vcpkg` | `0.2.15` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/mcgoo/vcpkg-rs |
| `version-compare` | `0.2.1` | `MIT` | vaegis-desktop/src-tauri | https://gitlab.com/timvisee/version-compare |
| `version_check` | `0.9.5` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/SergioBenitez/version_check |
| `voracious_radix_sort` | `1.2.2` | `MIT` | vaegis-desktop/src-tauri | https://github.com/lakwet/voracious_sort |
| `vswhom` | `0.1.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/nabijaczleweli/vswhom.rs |
| `vswhom-sys` | `0.1.3` | `MIT` | vaegis-desktop/src-tauri | https://github.com/nabijaczleweli/vswhom-sys.rs |
| `vtparse` | `0.6.2` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wez/wezterm |
| `walkdir` | `2.5.1` | `Unlicense/MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/BurntSushi/walkdir |
| `want` | `0.3.2` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/seanmonstar/want |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/bytecodealliance/wasi |
| `wasip2` | `1.0.4+wasi-0.2.12` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/bytecodealliance/wasi-rs |
| `wasm-bindgen` | `0.2.130` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wasm-bindgen/wasm-bindgen |
| `wasm-bindgen-futures` | `0.4.80` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/futures |
| `wasm-bindgen-macro` | `0.2.130` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/macro |
| `wasm-bindgen-macro-support` | `0.2.130` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/macro-support |
| `wasm-bindgen-shared` | `0.2.130` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/shared |
| `wasm-streams` | `0.5.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/MattiasBuelens/wasm-streams/ |
| `web-sys` | `0.3.107` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/web-sys |
| `web-time` | `1.1.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/daxpedda/web-time |
| `web_atoms` | `0.3.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/servo/html5ever |
| `webkit2gtk` | `3.1.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/webkit2gtk-rs |
| `webkit2gtk-sys` | `3.1.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/webkit2gtk-rs |
| `webpki-root-certs` | `1.0.12` | `CDLA-Permissive-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/rustls/webpki-roots |
| `webview2-com` | `0.39.1` | `MIT` | vaegis-desktop/src-tauri | https://github.com/wravery/webview2-rs |
| `webview2-com-macros` | `0.8.1` | `MIT` | vaegis-desktop/src-tauri | https://github.com/wravery/webview2-rs |
| `webview2-com-sys` | `0.39.1` | `MIT` | vaegis-desktop/src-tauri | https://github.com/wravery/webview2-rs |
| `wezterm-bidi` | `0.2.3` | `MIT AND Unicode-DFS-2016` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wez/wezterm |
| `wezterm-blob-leases` | `0.1.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wezterm/wezterm |
| `wezterm-color-types` | `0.3.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wez/wezterm |
| `wezterm-dynamic` | `0.2.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wezterm/wezterm |
| `wezterm-dynamic-derive` | `0.1.1` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wezterm/wezterm |
| `wezterm-input-types` | `0.1.0` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/wez/wezterm |
| `wide` | `1.8.0` | `Zlib OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/Lokathor/wide |
| `winapi` | `0.3.9` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/retep998/winapi-rs |
| `winapi-i686-pc-windows-gnu` | `0.4.0` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/retep998/winapi-rs |
| `winapi-util` | `0.1.11` | `Unlicense OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/BurntSushi/winapi-util |
| `winapi-x86_64-pc-windows-gnu` | `0.4.0` | `MIT/Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/retep998/winapi-rs |
| `window-vibrancy` | `0.8.1` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/tauri-plugin-vibrancy |
| `windows` | `0.62.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-collections` | `0.3.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-core` | `0.62.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-future` | `0.3.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-implement` | `0.60.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-interface` | `0.59.3` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-link` | `0.101.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-link` | `0.2.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-numerics` | `0.3.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-result` | `0.4.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-strings` | `0.5.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.101.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.45.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.52.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.59.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.61.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-targets` | `0.42.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/microsoft/windows-rs |
| `windows-targets` | `0.52.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-threading` | `0.2.1` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows-version` | `0.1.7` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/microsoft/windows-rs |
| `windows_aarch64_gnullvm` | `0.42.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/microsoft/windows-rs |
| `windows_aarch64_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows_aarch64_msvc` | `0.42.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/microsoft/windows-rs |
| `windows_aarch64_msvc` | `0.52.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows_i686_gnu` | `0.42.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/microsoft/windows-rs |
| `windows_i686_gnu` | `0.52.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows_i686_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows_i686_msvc` | `0.42.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/microsoft/windows-rs |
| `windows_i686_msvc` | `0.52.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows_x86_64_gnu` | `0.42.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/microsoft/windows-rs |
| `windows_x86_64_gnu` | `0.52.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows_x86_64_gnullvm` | `0.42.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/microsoft/windows-rs |
| `windows_x86_64_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `windows_x86_64_msvc` | `0.42.2` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/microsoft/windows-rs |
| `windows_x86_64_msvc` | `0.52.6` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/microsoft/windows-rs |
| `winnow` | `1.0.5` | `MIT` | vaegis-desktop/src-tauri | https://github.com/winnow-rs/winnow |
| `winreg` | `0.56.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/gentoo90/winreg-rs |
| `wit-bindgen` | `0.57.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/bytecodealliance/wit-bindgen |
| `writeable` | `0.6.4` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `wry` | `0.58.2` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri | https://github.com/tauri-apps/wry |
| `wyz` | `0.5.1` | `MIT` | vaegis-desktop/src-tauri | https://github.com/myrrlyn/wyz |
| `x11` | `2.21.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/AltF02/x11-rs.git |
| `x11-dl` | `2.21.0` | `MIT` | vaegis-desktop/src-tauri | https://github.com/AltF02/x11-rs.git |
| `xxhash-rust` | `0.8.21` | `BSL-1.0` | vaegis-desktop/src-tauri | https://github.com/DoumanAsh/xxhash-rust |
| `yada` | `0.7.0` | `MIT OR Apache-2.0` | vaegis-desktop/src-tauri | https://github.com/takuyaa/yada |
| `yoke` | `0.8.4` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `yoke-derive` | `0.8.4` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `zerocopy` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/google/zerocopy |
| `zerocopy-derive` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/google/zerocopy |
| `zerofrom` | `0.1.8` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `zerofrom-derive` | `0.1.8` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `zeroize` | `1.9.2` | `Apache-2.0 OR MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/RustCrypto/utils |
| `zerotrie` | `0.2.5` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `zerovec` | `0.11.9` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `zerovec-derive` | `0.11.7` | `Unicode-3.0` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/unicode-org/icu4x |
| `zlib-rs` | `0.6.9` | `Zlib` | vaegis-desktop/src-tauri | https://github.com/trifectatechfoundation/zlib-rs |
| `zmij` | `1.0.23` | `MIT` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/dtolnay/zmij |
| `zstd` | `0.13.6` | `BSD-3-Clause` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/gyscos/zstd-rs |
| `zstd-safe` | `7.4.2` | `BSD-3-Clause` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/gyscos/zstd-rs |
| `zstd-sys` | `2.2.0+zstd.1.6.0` | `BSD-3-Clause AND BSD-2-Clause` | vaegis-desktop/src-tauri, vaegis-public | https://github.com/gyscos/zstd-rs |

### 6.2 JavaScript / TypeScript Packages (`apps/vaegis-desktop`)

| Package | Version | License | Repository |
| :--- | :--- | :--- | :--- |
| `@oxc-project/types` | `0.161.0` | `MIT` | git+https://github.com/oxc-project/oxc.git |
| `@rolldown/binding-darwin-arm64` | `1.4.0` | `MIT` | git+https://github.com/rolldown/rolldown.git |
| `@rolldown/pluginutils` | `1.1.2` | `MIT` | git+https://github.com/rolldown/plugins.git |
| `@tauri-apps/api` | `2.13.0` | `Apache-2.0 OR MIT` | git+https://github.com/tauri-apps/tauri.git |
| `@types/react` | `19.3.3` | `MIT` | https://github.com/DefinitelyTyped/DefinitelyTyped.git |
| `@types/react-dom` | `19.3.0` | `MIT` | https://github.com/DefinitelyTyped/DefinitelyTyped.git |
| `@vitejs/plugin-react` | `6.3.1` | `MIT` | git+https://github.com/vitejs/vite-plugin-react.git |
| `csstype` | `3.2.4` | `MIT` | https://github.com/frenic/csstype |
| `detect-libc` | `2.1.2` | `Apache-2.0` | git://github.com/lovell/detect-libc.git |
| `fdir` | `6.5.0` | `MIT` | git+https://github.com/thecodrr/fdir.git |
| `fsevents` | `2.3.3` | `MIT` | https://github.com/fsevents/fsevents.git |
| `lightningcss` | `1.33.0` | `MPL-2.0` | https://github.com/parcel-bundler/lightningcss.git |
| `lightningcss-darwin-arm64` | `1.33.0` | `MPL-2.0` | https://github.com/parcel-bundler/lightningcss.git |
| `lucide-react` | `1.91.0` | `ISC` | https://github.com/lucide-icons/lucide.git |
| `nanoid` | `3.3.20` | `MIT` | ai/nanoid |
| `picocolors` | `1.1.1` | `ISC` | alexeyraspopov/picocolors |
| `picomatch` | `4.0.7` | `MIT` | micromatch/picomatch |
| `postcss` | `8.5.35` | `MIT` | postcss/postcss |
| `react` | `19.3.1` | `MIT` | https://github.com/react/react.git |
| `react-dom` | `19.3.1` | `MIT` | https://github.com/react/react.git |
| `rolldown` | `1.4.0` | `MIT` | git+https://github.com/rolldown/rolldown.git |
| `scheduler` | `0.28.0` | `MIT` | https://github.com/react/react.git |
| `source-map-js` | `1.3.0` | `BSD-3-Clause` | 7rulnik/source-map-js |
| `tinyglobby` | `0.2.17` | `MIT` | git+https://github.com/SuperchupuDev/tinyglobby.git |
| `typescript` | `5.9.3` | `Apache-2.0` | https://github.com/microsoft/TypeScript.git |
| `vite` | `8.4.2` | `MIT` | git+https://github.com/vitejs/vite.git |
