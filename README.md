# Emerald Legacy 3DS Tools

Check local inputs and builds for a personal Emerald Legacy 3DS port. This is **not** the port source, an installer or a download of the game.

Requires Python 3.9+ and Git. No third-party Python packages.

```sh
python3 tools/legacy3ds.py check-inputs emerald.gba emerald-legacy.gba /path/to/emerald-3ds /path/to/legacy-source
python3 tools/legacy3ds.py plan-merge /path/to/base /path/to/port /path/to/legacy
python3 tools/legacy3ds.py inspect build.3dsx --require-smdh --require-romfs
python3 tools/legacy3ds.py compare build.3dsx backup.3dsx
python3 -B -m unittest discover -s tests -v
```

- `check-inputs` checks the two uncompressed ROM hashes and the upstream HEAD commits for Emerald 3DS 0.6.0 and Legacy 1.1.4. It does not certify a clean worktree.
- `plan-merge` counts paths changed on each side against an explicit common base. Use `--paths` to list them. It does not merge, detect renames, or open file contents. Review any divergent paths before integrating.
- `inspect` checks 3DSX section bounds and prints SHA-256 digests without extracting content. Use `--expect-sha256` to check a transfer. It does not validate every relocation, directory entry or game behavior.
- `compare` reports whether the files are identical and which of the program, SMDH and RomFS sections match. It does not rebuild either file.
- Exit codes: `0` for success, `1` for different builds, `2` for invalid input or a failed check.

Use your own baseline dump and obtain the [Legacy 1.1.4 patch](https://github.com/cRz-Shadows/Pokemon_Emerald_Legacy/releases/tag/V1.1.4) from its authors. These tools do not apply that GBA patch to a Nintendo 3DS build. A local 3DS port still requires the integration, SDK and game data described in the [upstream development guide](https://github.com/ZallaxDev/emerald-3ds/blob/v0.6.0/docs/DEVELOPMENT.md).

[MIT license](LICENSE) for the tools here. See [NOTICE.md](NOTICE.md) for upstream scope. Run `python3 tools/check_publish.py --repo .` after staging to check the fixed allowlist and obvious sensitive content. A passing scan does not establish redistribution rights.
