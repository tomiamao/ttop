# ttop

A lightweight, terminal-based Linux system monitor written in C++ using the ncurses library.

## Overview

`ttop` provides a real-time, interactive view of your Linux system's health directly in the terminal. It reads data from the Linux `/proc` filesystem and renders a continuously refreshing dashboard showing CPU usage, memory consumption, and a live process list.

## Features

- **System Information Panel**
  - OS name and kernel version
  - Overall CPU utilisation (with ASCII progress bar)
  - Per-core CPU utilisation (with ASCII progress bars)
  - Memory usage percentage (with ASCII progress bar)
  - Total and running process counts
  - System uptime

- **Process List Panel**
  - Displays running processes in pages of 10, cycling every second
  - Columns: PID, User, CPU (%), RAM (MB), Uptime, Command

- **Live Updates** — refreshes every second

## Requirements

- Linux (reads `/proc` and `/etc/os-release`)
- C++11 or later
- `ncurses` library

### Install ncurses (Debian/Ubuntu)

```bash
sudo apt-get install libncurses5-dev libncursesw5-dev
```

## Building

```bash
g++ main.cpp -lncurses -o ttop
```

## Usage

```bash
./ttop
```

Press `Ctrl+C` to exit.

## Project Structure

| File | Description |
|---|---|
| `main.cpp` | Entry point; sets up ncurses windows and the main render loop |
| `SysInfo.h` | Aggregates system-level metrics (CPU, RAM, uptime, process counts) |
| `ProcessContainer.h` | Manages the list of running processes, refreshed each cycle |
| `ProcessParser.h` | Parses `/proc` entries to extract per-process and system stats |
| `Process.h` | Represents a single process and its attributes |
| `util.h` | Utility helpers: time formatting, ASCII progress bars, file stream wrapper |
| `constants.h` | CPU state enum and `/proc` path constants |

## How It Works

1. On startup, `SysInfo` and `ProcessContainer` objects are initialised, reading an initial snapshot from `/proc`.
2. The main loop (in `main.cpp`) redraws two ncurses windows every second:
   - **Top window** — system stats via `writeSysInfoToConsole()`
   - **Bottom window** — paginated process list via `getProcessListToConsole()`
3. CPU percentages are calculated by comparing two consecutive `/proc/stat` snapshots, giving an accurate delta-based reading.

## License

See [LICENSE](LICENSE).
