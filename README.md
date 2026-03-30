# ttop

A lightweight Linux system monitor written in C++, inspired by `htop`. It reads directly from the `/proc` filesystem and renders a live terminal UI using **ncurses**, refreshing every second.

---

## Features

- **System Overview**
  - OS name and kernel version
  - CPU usage (main + per-core) displayed as progress bars
  - Memory usage as a progress bar
  - Total and running process counts
  - System uptime

- **Process List**
  - Displays: PID, User, CPU (%), RAM (MB), Uptime, Command
  - Auto-paginates through all running processes (10 per page)
  - Refreshes every second

---

## Preview

```
+----------------------------------------------------------+
| OS: Ubuntu 22.04 LTS                                     |
| Kernel version: 5.15.0-91-generic                        |
| CPU:    0%% ||||||||||||||||||||||||                      |
| Other cores:                                             |
|        0%% ||||||||||||||||||||||||                      |
|        0%% ||||||||||||||||||||||||                      |
| Memory: 45%% |||||||||||||||||||||||                     |
| Total Processes: 212                                     |
| Running Processes: 1                                     |
| Up Time: 3:42:17                                         |
+----------------------------------------------------------+
| PID:  User:  CPU[%]:  RAM[MB]:  Uptime:  CMD:           |
| 1     root   0.00     0.394     3:42:1   /sbin/init...  |
| ...                                                      |
+----------------------------------------------------------+
```

---

## Prerequisites

- Linux (reads from `/proc/`)
- `g++` (C++11 or later)
- `ncurses` development library

Install ncurses on Ubuntu/Debian:
```bash
sudo apt-get install libncurses5-dev libncursesw5-dev
```

---

## Build & Run

```bash
# Compile
g++ main.cpp -lncurses -o ttop

# Run
./ttop
```

---

## Project Structure

```
.
├── main.cpp              # Entry point — ncurses UI setup and main loop
├── ProcessParser.h       # Static methods for parsing /proc/ filesystem
├── Process.h             # Process class (pid, user, cpu, mem, uptime, cmd)
├── ProcessContainer.h    # Manages and paginates the process list
├── SysInfo.h             # Aggregates system-level stats (CPU, memory, OS, etc.)
├── constants.h           # /proc/ path constants and CPU state enum
├── util.h                # Utility helpers (progress bar, time converter, file stream)
└── LICENSE
```

---

## How It Works

| Component | Responsibility |
|---|---|
| `ProcessParser` | Reads raw data from `/proc/<pid>/` and `/proc/` system files |
| `Process` | Wraps per-process metrics into a single object |
| `ProcessContainer` | Holds the full process list, refreshes it each tick, paginates output |
| `SysInfo` | Computes CPU delta between ticks to calculate usage %, collects memory/OS/kernel info |
| `Util` | Renders ASCII progress bars and formats uptime strings |
| `main.cpp` | Drives the ncurses render loop — two windows (sys info + process list), 1s sleep |

---

## License

[MIT](LICENSE)
