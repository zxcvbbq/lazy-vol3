# lazy-vol3

**An interactive terminal workspace for memory forensics.**

Open a memory capture once, then run Volatility-compatible plugins against it in the same session. lazy-vol3 identifies the operating system, resolves kernel symbols automatically, and puts plugin settings and searchable results in a split-pane terminal interface.

## Quick start

```sh
lazy-vol3 capture.raw
```

1. Press `/` in the plugin list to filter by name. Press `Enter` to finish filtering, then select a plugin and press `Enter` to open its **Options**.
2. Set any plugin options and choose an output directory for files the plugin writes. Press `F5` or `x` to run it.
3. Press `/` in **Results** to search across the current table. Use `c` to limit the search to one column or `Enter` on a selected cell to open its full value.

For example, on a Windows capture, run `windows.filescan.FileScan` and search its **Name** column for part of a path. To extract a file at a known address, open `windows.dumpfiles.DumpFiles` and set its `virtaddr` or `physaddr` field and the output directory.

## Build from source

Use a current stable Rust toolchain and a native C compiler. On Windows, use the x64 Developer Command Prompt for Visual Studio with the MSVC C++ build tools installed.

```sh
git clone https://github.com/zxcvbbq/lazy-vol3.git
cd lazy-vol3
cargo build --release --locked
```

The executable is `target/release/lazy-vol3` on Linux and macOS, or `target\release\lazy-vol3.exe` on Windows. Run it directly or put it on your `PATH` to use the commands above. The release workflow targets Windows x86-64, Linux x86-64 and ARM64, and macOS x86-64 and ARM64. Each published archive includes the executable, README, license, and build information, with a separate SHA-256 checksum.

## Capture and kernel support

Supported input formats include raw memory, Windows full and bitmap crash dumps, ELF and Xen cores, LiME, AVML, QEMU savevm streams, and VMware memory paired with a `.vmss` or `.vmsn` file.

| Captured system | Kernel analysis |
| --- | --- |
| Windows | x86-family captures with matching symbols |
| Linux | x86-family captures with matching symbols |
| macOS | 64-bit Intel Darwin 10.x captures with matching symbols and valid page tables |

General-purpose plugins remain available when lazy-vol3 cannot identify the kernel or load its symbols. The capture's architecture is separate from the architecture of the machine running lazy-vol3.

## Symbols

Local and cached symbols are checked first. On a local miss, lazy-vol3 uses the Microsoft symbol server for Windows PDBs and the [Abyss symbol index](https://github.com/Abyss-W4tcher/volatility3-symbols) for Linux and supported macOS captures. The capture stays on your machine.

```sh
lazy-vol3 capture.raw --custom "/path/to/symbols"
lazy-vol3 capture.raw --custom "/path/to/symbols" --offline
```

`--custom` searches the supplied folder before the default locations. It accepts loose Intermediate Symbol Format (ISF) files or a Volatility-style folder containing `windows/`, `linux/`, or `mac/`. ISFs can be plain `.json` or compressed as `.json.xz`, `.json.gz`, or `.json.bz2`. `--offline` limits lookup to local files and the cache. Press `i` to see the paths and lookup status, or `r` to retry after adding symbols without reopening the capture.

Default search locations include `VOLRS_SYMBOL_PATH` (colon-separated), `$XDG_DATA_HOME/vol-rs/symbols` or `$HOME/.local/share/vol-rs/symbols`, and bundled symbols. The cache uses the first configured location below:

| Environment variable | Cache directory |
| --- | --- |
| `XDG_CACHE_HOME` | `$XDG_CACHE_HOME/volatility3/vol-rs/` |
| `HOME` | `$HOME/.cache/volatility3/vol-rs/` |
| `LOCALAPPDATA` | `%LOCALAPPDATA%\lazy-vol3\vol-rs\` |

## Keyboard reference

| Area | Keys | Action |
| --- | --- | --- |
| Workspace | `Tab` / `Shift+Tab` | Move focus between Plugins, Tabs, and the active pane. |
| Plugins | `/`, `↑` / `↓`, `Enter` | Filter by name, move selection, or open Options. |
| Tabs | `←` / `→`, `Enter` | Select Options or Results and focus the pane. |
| Options | `↑` / `↓`, `Enter` | Move between fields; edit text, toggle a boolean, or cycle choices. Use commas between list items. |
| Workspace | `F5` or `x` | Run the selected plugin. |
| Results | `/`, `c` | Search cell values or cycle the column scope. |
| Results | `↑` / `↓`, `PgUp` / `PgDn`, `←` / `→` | Navigate rows and columns. `Home` returns to the first row and column. |
| Results | `Enter` | Open the full cell value. Scroll with the arrow and page keys; return with `Esc` or `Enter`. |
| Workspace | `i`, `r` | Open capture details or retry symbol lookup. |
| Workspace | `q` or `Ctrl+C` | Quit. An active plugin run finishes before the app exits. |

Search is literal and case-insensitive, including multiline cells. Tree results keep surrounding branches visible for context without counting those rows as matches. Changing plugins or running a plugin again clears its previous results and search. While editing text, `Ctrl+U` clears the field; `Enter` finishes editing, and `Esc` cancels an option edit.

## License

[Volatility Software License 1.0](LICENSE).
