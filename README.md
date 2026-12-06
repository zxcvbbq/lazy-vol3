# lazy-vol3

Analyze memory captures from a terminal workspace with automatic kernel and symbol lookup, plugin forms, and searchable results.

## Build and run

Use stable Rust and a native C toolchain. On Windows, build from an x64 Developer Command Prompt with the MSVC C++ build tools installed.

```sh
cargo build --release --locked
lazy-vol3 capture.raw
lazy-vol3 capture.raw --custom /path/to/symbols --offline
```

Cargo writes the binary to `target/release/` (`lazy-vol3.exe` on Windows). Run it from that folder or put it on your `PATH`. Release archives include the executable, this README, `LICENSE`, and `BUILD-INFO`, with a SHA-256 file published alongside each archive. The release workflow targets Windows x86-64, Linux x86-64 and ARM64, and macOS x86-64 and ARM64.

## Captures and symbols

The app identifies raw physical memory and recognizes Windows full and bitmap crash dumps, ELF and Xen cores, LiME, AVML, QEMU savevm streams, and VMware memory with a sibling `.vmss` or `.vmsn`. Kernel analysis supports x86-family Windows and Linux captures with matching symbols. macOS kernel analysis currently supports 64-bit Intel Darwin 10.x captures with matching symbols and valid page tables. Generic plugins remain available when the kernel is unsupported or unidentified.

The app looks for matching local symbols first. `--custom` takes an existing folder and searches it before configured defaults. It accepts loose Intermediate Symbol Format (ISF) files and Volatility-style symbol directories (`windows/`, `linux/`, `mac/`). Files can be plain `.json` or compressed as `.json.xz`, `.json.gz`, or `.json.bz2`. Default locations include `VOLRS_SYMBOL_PATH` (colon-separated), `$XDG_DATA_HOME/vol-rs/symbols` or `$HOME/.local/share/vol-rs/symbols`, and bundled symbols. Press `i` to see the locations in use.

On a local miss, Windows uses the Microsoft symbol server to fetch the matching PDB and converts it to an ISF. Linux and supported macOS captures use a kernel banner to look up the matching ISF in the Abyss symbol index. The capture stays on the local machine. `--offline` uses local and previously cached symbols, including cached Windows PDBs. Add symbols to a search folder and press `r` to retry against the open capture.

The first available environment variable determines the cache location.

| Environment | Cache directory |
| --- | --- |
| `XDG_CACHE_HOME` | `$XDG_CACHE_HOME/volatility3/vol-rs/` |
| `HOME` | `$HOME/.cache/volatility3/vol-rs/` |
| `LOCALAPPDATA` | `%LOCALAPPDATA%\lazy-vol3\vol-rs\` |

Under that directory, `pdb/` stores fetched PDBs, `windows-isf/` stores converted Windows symbols, `remote-isf/` stores downloaded ISFs, and `index/` stores downloaded symbol indexes. `symbols/`, `banners.tsv`, and `images.tsv` hold derived lookup data.

## Keyboard controls

| Where | Keys | Action |
| --- | --- | --- |
| Anywhere | `Tab` / `Shift+Tab` | Cycle focus through Plugins, Tabs, and the active pane. |
| Plugins | `/`, then type | Filter plugin names. `Enter` or `Esc` finishes. `Ctrl+U` clears the filter while editing. |
| Plugins | `↑` / `↓` or `k` / `j`, `Enter` | Select a plugin and focus its Options. |
| Tabs | `←` / `→`, `Enter` | Choose Options or Results and focus the pane. |
| Options | `↑` / `↓` or `k` / `j`, `Enter` | Select a field, then edit text, toggle a boolean, or cycle choices. |
| Option editor | `Enter`, `Esc`, `Ctrl+U` | Save, cancel, or clear the draft. Use commas between list items. |
| Workspace | `F5` or `x` | Run the selected plugin and open Results. |
| Results | `/`, then type | Search complete displayed cell values with case-insensitive literal matching. `Enter` or `Esc` finishes editing. `Ctrl+U` clears the query while editing. |
| Results | `c` | Cycle search scope through all columns and each individual column. |
| Results | `↑` / `↓` or `k` / `j`, `PgUp` / `PgDn` | Select rows or move by ten rows. |
| Results | `←` / `→` or `h` / `l`, `Home` | Select and scroll to a column, or return to the first row and column. |
| Results | `Enter` | Open the selected cell's full value. Use arrows and page keys to scroll and `Esc` or `Enter` to return. |
| Workspace | `i`, `r` | Open image and symbol details, or retry symbol lookup. |
| Workspace | `q` or `Ctrl+C` | Quit. `Ctrl+C` also works while editing. A running plugin finishes its writes before exit. |

Each plugin run uses the output directory shown in Options. It starts at the current working directory and can be set to any existing folder before running a plugin. Results search preserves tree ancestors and descendants as context. The match count counts only rows with a matching cell. Changing plugins or running again clears the prior grid and query.

## License

Volatility Software License 1.0. See [LICENSE](LICENSE).
