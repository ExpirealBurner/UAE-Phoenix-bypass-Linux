# drover-linux

A Linux port of [Discord Drover](https://github.com/hdrover/discord-drover)'s networking core, targeting the native **Discord Phoenix** client. It's an `LD_PRELOAD` shared object instead of a Windows DLL injected via a shimmed `Discord.exe` — on Linux there's no need for the injector/launcher dance, just preload the library when you start Discord.

It replicates the two things the Windows version actually does to Discord's own traffic (it skips the Windows-only parts: registry proxy spoofing, the installer, the `Discord.exe` shim/update-survival machinery — none of that has a Linux equivalent or a Linux need):

1. **TCP → proxy.** Hooks `connect()`. If a proxy is configured, every outgoing TCP connection is transparently handshaked through a SOCKS5 or HTTP CONNECT proxy (with optional Basic auth) before Phoenix's own code ever sees the socket. Phoenix doesn't need to know a proxy exists at all.

2. **UDP voice decoy.** Hooks `send()`/`sendto()`. The first time it sees Discord's 74-byte voice IP-discovery packet (header `00 01 00 46`) on a socket, it replays an optional decoy payload plus two single-byte packets before letting the real packet through — the same trick `DoUdpDiscovery()` does in the original `drover.dpr`, which is what helps dodge local UDP/voice blocking. This runs independently of the proxy (works in "Direct mode" too).

## Build

```
git clone https://github.com/ExpirealBurner/UAE-Phoenix-bypass-Linux

cd UAE-Phoenix-bypass-Linux

make
```

Needs a C compiler and glibc dev headers only (`gcc`, `pthread`, `dl`).

## Configure

Copy `config/drover.ini.example` to `~/.config/drover/drover.ini` and edit:

```
[drover]
proxy = socks5://127.0.0.1:1080
; proxy = http://user:pass@127.0.0.1:8080
;packet = /home/you/.config/drover/drover-packet.bin
```

## Run

```
./launch-drover.sh
```

This tries to auto-detect your Phoenix install under the usual Discord locations (`~/.config/discord`, the Flatpak path, `/opt/discord`, etc.), finds the newest `phoenix-*` folder, and `exec`s its binary with `LD_PRELOAD=drover.so`. If auto-detect misses, point it at the binary directly:

```
./launch-drover.sh /path/to/phoenix-1.2.3/discord
```

Or wire it up manually wherever you'd normally launch Discord:

```
LD_PRELOAD=/path/to/drover.so /path/to/phoenix-*/discord
```

## Although

\*\*If Discord Phoenix doesn’t connect to the internet, you may need to make your drover.ini look slightly different. refer to fixdrover.ini inside the "config" folder within "UAE-Phoenix-bypass-Linux"

\*\*(THIS PROJECT WAS FULLY VIBECODED WITH CLAUDE AND IT’S LIKELY GOING TO HAVE ISSUES. PLEASE KEEP NOTE OF THAT WHEN DEBUGGING.)

Side note: If “./launch-drover.sh” doesn’t work/doesn’t connect to discord, use LD\_PRELOAD=/path/to/drover.so /path/to/phoenix-\*/discord instead.\*\*

