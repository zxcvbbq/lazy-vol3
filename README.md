# lazy-vol3

**An interactive terminal workspace for memory forensics.**

Open a memory capture once, then run Volatility-compatible plugins against it in the same session. lazy-vol3 identifies the operating system, resolves kernel symbols automatically, and puts plugin settings and searchable results in a split-pane terminal interface.

## Quick start

Download the archive for your OS and CPU from [GitHub Releases](https://github.com/zxcvbbq/lazy-vol3/releases), then extract it and run the executable from a terminal.

```sh
./lazy-vol3 capture.raw
```

On Windows, run `.\lazy-vol3.exe capture.raw` in PowerShell.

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

The executable is `target/release/lazy-vol3` on Linux and macOS, or `target\release\lazy-vol3.exe` on Windows. Run it directly or put it on your `PATH` to use the commands above. The release workflow targets Windows x86-64, Linux x86-64 and ARM64, and macOS x86-64 and ARM64. It packages a single executable with the README, licenses, and build information, and publishes a separate SHA-256 checksum.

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

`--custom` searches the supplied folder before the default locations. It accepts loose Intermediate Symbol Format (ISF) files or a Volatility-style folder containing `windows/`, `linux/`, or `mac/`. ISFs can be plain `.json` or compressed as `.json.xz`, `.json.gz`, or `.json.bz2`. `--offline` limits lookup and symbol building to local files and the cache. Press `i` to see the paths and lookup status, or `r` to retry after adding symbols without reopening the capture.

### Automatic Linux symbol building

When the existing sources have no matching ISF for an x86 Linux capture, lazy-vol3 looks for a `vmlinux` with DWARF beside the capture, in `--custom` and the symbol folders, and in standard Linux debug directories. Online, it can also fetch kernel debug data by the capture's build ID, including from Arch Linux and openSUSE debuginfod servers, or find debug packages for Ubuntu, Debian, Parrot, Kali, Fedora, CentOS, Rocky Linux, and AlmaLinux. Availability depends on the distribution keeping the exact kernel build online. If the search fails, put the matching `vmlinux` or `vmlinux-<kernel-release>` beside the capture and press `r`.

The capture header shows the search, download, extraction, conversion, and verification stages. lazy-vol3 uses `dwarf2json` to convert the kernel's DWARF, checks the full kernel banner, and saves a `lazy-vol3-linux-<hash>.json.xz` beside the capture. It loads the ISF in the current session and reuses it on later opens. Downloads and intermediate files use temporary storage. Downloaded packages can be large and converting kernel DWARF can use several gigabytes of RAM.

To create that file without opening the app, pass `--symbols`:

```sh
lazy-vol3 capture.raw --symbols
lazy-vol3 capture.raw --symbols --offline
```

When lazy-vol3 builds a symbol file, it prints progress and the path beside the capture, then exits. It exits quietly when it finds matching symbols or finds no Linux kernel banner. `--custom`, `--offline`, and the cache settings below apply as usual. A failed build exits with a nonzero status.

Released executables include `dwarf2json`, so no separate install is needed. A source build uses `dwarf2json` from `PATH`, or the path in `LAZY_VOL3_DWARF2JSON`; install it with `go install github.com/volatilityfoundation/dwarf2json@v0.9.0`. To produce a self-contained source build, point `LAZY_VOL3_EMBED_DWARF2JSON` at the companion when running `cargo build --release`.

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
| Results | `e` | Choose an export format and save the completed results to a new file. |
| Workspace | `i`, `r` | Open capture details or retry symbol lookup. |
| Workspace | `q` or `Ctrl+C` | Quit after any active plugin run, export, or symbol build finishes. |

Search is literal and case-insensitive, including multiline cells. Tree results keep surrounding branches visible for context without counting those rows as matches. Changing plugins or running a plugin again clears its previous results and search. While editing text, `Ctrl+U` clears the field; `Enter` finishes editing, and `Esc` cancels an option edit.

## Export results

With the Results pane focused, press `e`, use the arrow keys to choose a format, and press `Enter`. Edit the destination path and press `Enter` to save or `Esc` to cancel. Relative paths start in the directory where you launched lazy-vol3. The destination must be a new file in an existing local folder. Exports include every row of the completed result, regardless of the current search or column scope.

CSV, JSON, JSONL, and Mermaid are available in every build. For Arrow IPC streams and Snappy-compressed Parquet, use a build with `columnar-export`. The release workflow enables this feature. To enable it when building from source, run `cargo build --release --locked --features columnar-export`.

Arrow and Parquet preserve typed values, including raw bytes, unsigned addresses, nulls, and timestamps at millisecond resolution. Tree results include zero-based `_vol_id` and nullable `_vol_parent_id` columns. Flat results contain only the plugin's columns.

The exporters apply the Volatility 3 type mapping to each lazy-vol3 plugin's column declarations. Where the Rust and Python declarations differ, so do the exported types.

| Column | lazy-vol3 (Rust) | Volatility 3 (Python) |
| --- | --- | --- |
| `CmdLine.PID` | `UInt64` | `Int64` |
| `Envars.Block` | `UInt64` | `Utf8` |
| `Cachedump.Hash` | `Utf8` | `Binary` |

## License

[Volatility Software License 1.0](LICENSE).
