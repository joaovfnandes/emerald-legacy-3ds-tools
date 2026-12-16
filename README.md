# Emerald Legacy 3DS Tools

**Tools only.** Check local inputs and compare 3DSX builds for a personal Pokémon Emerald Legacy port. This repository does not include the port, a game download or an installer.

## <img src="docs/images/voxel.svg" alt="" width="24" height="24"> Route 101

The path north from Littleroot Town in both modes. In Voxel mode the camera tilts, the trees gain depth and the map stays on the lower screen.

| 2D · Top-down view | Voxel · 3D view |
| :---: | :---: |
| ![Route 101 from above, with the player between two rows of trees](docs/images/route-101-2d.png) | ![Route 101 at an angle, with raised trees and the path visible beyond them](docs/images/route-101-voxel.png) |

## <img src="docs/images/evolution.svg" alt="" width="24" height="24"> Evolutions without trading

| Scyther → Scizor | Kadabra → Alakazam |
| :---: | :---: |
| ![Evolution screen confirming that Scyther became Scizor](docs/images/metal-coat.png) | ![Evolution screen confirming that Kadabra became Alakazam](docs/images/level-42.png) |
| Scyther evolved with a Metal Coat. | Kadabra evolved at level 42. |

These screenshots document a private test build running in the Azahar emulator. They are **not** covered by the MIT license. See [credits and rights](NOTICE.md).

## <img src="docs/images/terminal.svg" alt="" width="24" height="24"> Command line

Requires Python 3.9+ and Git. No third-party Python packages.

```sh
python3 tools/legacy3ds.py check-inputs emerald.gba emerald-legacy.gba /path/to/emerald-3ds /path/to/legacy-source
python3 tools/legacy3ds.py plan-merge /path/to/base /path/to/port /path/to/legacy
python3 tools/legacy3ds.py inspect build.3dsx --require-smdh --require-romfs
python3 tools/legacy3ds.py compare build.3dsx backup.3dsx
python3 tools/legacy3ds.py check-title-change before.3dsx after.3dsx --expect-short "New title"
python3 tools/legacy3ds.py check-spawn-audit reference.json candidate.json
python3 -B -m unittest discover -s tests -v
```

- `check-inputs` checks the two uncompressed ROM hashes and the upstream HEAD commits for Emerald 3DS 0.6.0 and Legacy 1.1.4. It does not certify a clean worktree.
- `plan-merge` counts paths changed on each side against an explicit common base. Use `--paths` to list them. It does not merge, detect renames, or open file contents. Review any divergent paths before integrating.
- `inspect` checks 3DSX section bounds and prints SHA-256 digests without extracting content. Use `--expect-sha256` to check a transfer. It does not validate every relocation, directory entry or game behavior.
- `compare` reports whether the files are identical and which of the program, SMDH and RomFS sections match. It does not rebuild either file.
- `check-title-change` checks that at least one selected SMDH text field changed, all selected fields match the expected null-terminated UTF-16LE text with zero padding, and every other byte is identical. All 16 slots are selected by default; repeat `--slot N` for specific slots (0–15). Add `--expect-long "New description"` only if the long description may also change. Author, icons, SMDH settings, 3DSX header, program and RomFS must stay byte-identical. This is a read-only comparison, not a check of authenticity, emulator identity, save compatibility or how a launcher displays the title.
- Exit codes: `0` for success, `1` for different builds, `2` for invalid input or a failed check.

### Spawn-rate audit

`check-spawn-audit` checks locally prepared aggregates, not raw traces. It uses **eligible update frames**, never wall-clock seconds. Example (invented numbers):

```json
{
  "schema": 1,
  "state_key": "fixture-a",
  "eligible_frames": 200,
  "period_frames": 40,
  "reloaded_at_start": true,
  "extra_resets": 0,
  "expirations": 5,
  "capacity_skips": 2,
  "attempts": 3,
  "rejections": {"placement": 1},
  "accepted": 2,
  "presentation_events": 3,
  "first_presentations": 2,
  "recreations": 1
}
```

- Start immediately after reloading the timer. Declare the effective frame period (including any update on the zero tick). Count the updates that decrement the timer and the update that fires and reloads it. Exclude paused/loading frames. Keep the period fixed and do not reset it except on ordinary expiration. A complete period contributes one expiration.
- Classify each expiration once as blocked at capacity or attempted. Each attempt either registers one new logical spawn or is rejected for exactly one reason. Count first presentation by stable logical ID, not object/renderer slot; presentation of a previously shown ID is a recreation. Start without any pre-existing logical spawns awaiting their first presentation. Acceptance need not lead to a visible presentation.
- To compare, pass two JSON files. Use the same neutral `state_key` for a matched scenario (starting state, seed, input script and settings **other than the timer period**). Use equal eligible-frame counts and enough frames for at least one expiration in each run. Rates and ratios are exact fractions; an observed ratio can differ from the period ratio if windows end mid-cycle.
- The check catches inconsistent counts; it cannot recover or deduplicate IDs from aggregates, authenticate the declared state, or establish gameplay rates or correctness on its own. Keep real audit JSON outside this repository.

### Local inputs

Use your own baseline dump and obtain the [Legacy 1.1.4 patch](https://github.com/cRz-Shadows/Pokemon_Emerald_Legacy/releases/tag/V1.1.4) from its authors. These tools do not apply that GBA patch to a Nintendo 3DS build. A local 3DS port still requires the integration, SDK and game data described in the [upstream development guide](https://github.com/ZallaxDev/emerald-3ds/blob/v0.6.0/docs/DEVELOPMENT.md).

[MIT license](LICENSE) for the tools here. See [NOTICE.md](NOTICE.md) for upstream scope. Run `python3 tools/check_publish.py --repo .` after staging to check the fixed allowlist and obvious sensitive content. A passing scan does not establish redistribution rights.
