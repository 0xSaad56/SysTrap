# Packaging SysTrap for BlackArch / Arch Linux

SysTrap builds with just `gcc` + `nasm` and has **no runtime library
dependencies** by default (SHA-256 is vendored; the GTK GUI is opt-in). That
makes it a clean Arch/BlackArch package.

## Quick install from a checkout

```sh
# from the repo root
cd packaging
makepkg -si        # builds, runs tests, and pacman-installs systrap
```

This produces `/usr/bin/systrap` plus docs under `/usr/share/doc/systrap/` and
the reputation-feed helper at `/usr/share/systrap/fetch-reputation.sh`.

## Dependencies

| Role | Packages |
|------|----------|
| Build | `gcc`, `nasm` (`makedepends`) |
| Runtime | `glibc` only |
| Optional | `gtk3` (for `make GUI=1` / `--gui`), `bubblewrap` (for `--isolate`) |

On BlackArch/Arch:

```sh
sudo pacman -S --needed base-devel nasm      # build toolchain
sudo pacman -S --needed gtk3 bubblewrap      # optional features
```

## Manual build (no packaging)

```sh
make                 # TUI-only binary -> bin/systrap  (zero external libs)
make GUI=1           # also build the GTK dashboard (needs gtk3)
make test-all        # behavioural self-tests
sudo install -Dm755 bin/systrap /usr/local/bin/systrap
```

## Runtime notes on BlackArch

- **ptrace permissions.** SysTrap uses `ptrace`. If `kernel.yama.ptrace_scope`
  is restricted you may need to run it as root or relax the scope for a session:
  `sudo sysctl kernel.yama.ptrace_scope=0`. Analyze untrusted samples inside a VM.
- **`--isolate`** runs the target inside a `bubblewrap` container (tmpfs, no host
  mounts) — recommended when detonating real samples.
- **Reputation feed.** Populate the offline IP blocklist before an analysis run:
  `/usr/share/systrap/fetch-reputation.sh ~/.config/systrap/reputation.txt`
  then `SYSTRAP_REPUTATION=~/.config/systrap/reputation.txt systrap --net=monitor -- <sample>`.

## Publishing upstream (AUR / blackarch repo)

Switch the `PKGBUILD` `source=()` to the git form (commented in the file), push
a `v1.0.0` tag, run `updpkgsums`, then `makepkg --printsrcinfo > .SRCINFO`.
