# LTDE - High-Performance Multi-Threaded Log Parsing and Threat Detection Engine

**PDC Term Project – Group G#6**

| Reg. No. | Name |
|---|---|
| 247126 | Haani Bin Qaiser |
| 247172 | Syed Ali Haider |
| 247198 | Bilal Javed |
| 247154 | Shammas Ud Din |

**LTDE** is a small **SIEM / SOC tool** (Security Information and Event Management / Security Operations Centre). It collects the **real logs** of one or many computers, shows them live in one window, and detects attacks.

It is built with **Java + MPI (MPJ Express)**:
* every computer runs one **MPI process**;
* **rank 0** is the **SOC server** (it shows the window);
* the other ranks are **agents**;
* inside every process a **thread pool** does the work in parallel.

---

## What it does

| Feature | How |
|---|---|
| **Overview** | Dashboard: devices, logs collected, alerts by severity and type, latest alerts |
| **Full history** | At start-up LTDE loads the **complete** history of every log (no limit). The MPI processes on each computer share it: each reads a different slice of the record numbers with several threads (Bcast the order, Gather the results) |
| **Live logs** | After that, at the interval chosen in the header (default 15 s) the SOC asks the ticked devices for their new logs: Windows System, Application, Security (admin), Defender, PowerShell, Task Scheduler, Firewall, Remote Desktop, plus any file in the `watch` folder. **Pause live** freezes the view; **Refresh** then fetches once |
| **Choose devices** | On the Devices tab, tick one, a few or all devices. Only ticked devices are asked for logs and shown |
| **Alerts** | 17 threat types, e.g. malware found by Defender, antivirus turned off, log cleared, new admin user, suspicious PowerShell, SQL injection, password guessing (counted over **all** devices) |
| **Import** | Load any log file (Windows / Linux / web server / JSON). It is **split between all MPI processes** and analysed in parallel |
| **Export** | Logs as CSV (Excel) or JSON (can be imported again on another machine); alerts as CSV |
| **Speed Test (MPI)** | **Full test**: a big real log file is split between 1..N MPI processes × 1..T threads and every run is compared with 1 × 1 (speed-up, efficiency, Amdahl's law, same-result check). **Compare A vs B**: two settings you choose (e.g. 1×1 vs 4×3), 3 alternating runs each, median compared. Every result is saved in `timing_logs/` and can be reopened from **Saved results**; the last one is shown on start |
| **Tutorial** | Guided tour on the first launch; the **Tutorial** button replays it |

---

## How to run

You need **JDK 17+** and **MPJ Express** on every computer.

### Easiest: the LTDE Launcher (`LTDE.exe`)
`package-exe.bat` builds `release\LTDE\LTDE.exe` and `release\LTDE-win64.zip`. Unzip it to the **same folder on every computer**, e.g. `C:\LTDE`, then open `LTDE.exe`:

| Mode | Use it when |
|---|---|
| **This computer only** | One PC. Choose the number of MPI processes and press **Start LTDE** |
| **Join as an agent** | On every *other* PC first. Press **Start agent**: this starts the MPJ daemon and shows the PC's IP address |
| **Several computers** | On the SOC PC. Press **Find computers on my network** (it finds every PC with a running agent) or **Add IP...**, then **Start LTDE**. The launcher writes `machines.txt` with this PC first (= rank 0 = SOC server) and starts the MPI job on all of them |

Allow Java through the Windows Firewall when Windows asks. The launcher finds MPJ Express by itself (`MPJ_HOME`, or a folder like `C:\mpj-v0_44`). LTDE writes its timing logs and `watch` folder in `Documents\LTDE`.

### One computer (command line)
```
build.bat
run.bat 4          (4 MPI processes on this computer)
```
The window opens. All 4 processes run on this PC. Only one of them collects this PC's logs (no duplicates); all 4 share the work of file analysis.

To see the **Security** log (sign-ins), open the terminal **as administrator** before running.

### Several computers (command line, same Wi-Fi / LAN)
1. On **every** computer: install JDK + MPJ Express, copy this folder to the **same path** (e.g. `C:\LTDE`), allow Java in the firewall, then run `%MPJ_HOME%\bin\mpjdaemon.bat -boot`.
2. On the SOC computer: put the IP address of every computer in `machines.txt`, **SOC computer first**.
3. Run `run-cluster.bat 3` (3 = number of processes, e.g. one per computer).

MPJ Express connects the computers over the network (daemon ports 40055 / 40052 / 40002).

With `make`: `make build`, `make run NP=4`, `make cluster NP=3`.

---

## How it works

```
        rank 0 = SOC server (window)                 rank 1, 2, ... = agents (other PCs)
 ┌──────────────────────────────────────┐        ┌─────────────────────────────────┐
 │ 1. MPI Bcast  Command  ──────────────┼──────► │ receive Command                 │
 │ 2. MPI Scatter file pieces (import) ─┼──────► │ receive my piece                │
 │ 3. my own part (thread pool)         │        │ 3. my part (thread pool)        │
 │ 4. MPI Gather  results ◄─────────────┼─────── │ send my Result                  │
 │ 5. merge, count failed logins over   │        └─────────────────────────────────┘
 │    all devices, show in the window   │
 └──────────────────────────────────────┘
```

* **Collect round** (live logs): `Bcast` the command, each selected device reads its new logs (one thread per log source) and parses/checks them (thread pool), then `Gather` sends them to rank 0.
* **Analyze round** (import / speed test): rank 0 cuts the file into pieces at line ends, `Scatter` gives one piece to each process, each analyses it with a thread pool, and `Gather` collects the results.
* **No race conditions:** every thread writes only into its own `Result`; results are merged after the threads finish (`Future.get()`). On rank 0 only the main thread calls MPI; the window gives it jobs through a queue.

### MPI calls used

| Call | Where | Why |
|---|---|---|
| `MPI.Init`, `MPI.Finalize` | `Main` | start / stop MPI |
| `Gather` | `Cluster.introduce` | every rank tells rank 0 its computer name, IP and OS |
| `Scatter` (INT) | `Cluster.introduce` | rank 0 tells each rank whether it collects logs (only the first rank on each computer) |
| `Bcast` (OBJECT) | `Cluster.broadcast` | rank 0 sends the Command (COLLECT / ANALYZE / STOP) |
| `Scatter` (OBJECT) | `Cluster.analyzeRound` | rank 0 sends each process its piece of the file |
| `Gather` (OBJECT) | `Cluster.gather` | every process sends its Result back |

---

## Files (21 Java files in `src/ltde`)

| File | What it does |
|---|---|
| `Main.java` | Starts MPI; rank 0 opens the window, other ranks become agents |
| `Launcher.java` | The LTDE Launcher (no MPI): finds agents on the network, starts the MPJ daemon, writes the machines file, starts the MPI job |
| `Cluster.java` | **All MPI code**: Bcast / Scatter / Gather rounds |
| `Collector.java` | Reads this computer's real logs (only new lines each time) |
| `Parser.java` | Turns one log line (Windows / Linux / web / JSON) into a `LogEvent` |
| `Detector.java` | Threat rules |
| `Analyzer.java` | Thread pool that parses + checks many lines in parallel |
| `Store.java` | The SOC's memory: devices, logs, alerts, cross-device password-guessing rule |
| `ExportImport.java` | CSV / JSON export, "bigger copy" for speed tests |
| `LogEvent`, `Alert`, `Threat`, `Command`, `DeviceInfo` | Simple data classes (sent over MPI, so they are `Serializable`) |
| `SocWindow.java` | Main window, toolbar, live timer (pause / refresh), notifications, timing logs |
| `Tutorial.java` | First-launch guided tour (highlights each control) |
| `OverviewPanel`, `DevicesPanel`, `LogsPanel`, `AlertsPanel`, `SpeedPanel` | The five tabs (Logs and Alerts have a device drop-down: one device or all ticked devices) |

Other files:
* `build.bat`, `run.bat`, `run-cluster.bat`, `package-exe.bat`, `Makefile`, `machines.txt`
* `lib/flatlaf-3.5.4.jar`: the window's look and its light/dark theme
* `real_samples/`: real SSH server logs with real attacks, from the [LogHub](https://github.com/logpai/loghub) dataset
* `backup_old_version.zip`: the previous version

---

## Results on our laptop (Ryzen 5 5650U, 6 cores / 12 threads, 4 MPI processes)

32 MB of real SSH logs (the LogHub sample repeated 150×), 300,000 lines:

| Processes × threads | Time | Speed-up | Same result |
|---|---|---|---|
| 1 × 1 | 842 ms | 1.00× | yes |
| 1 × 3 | 366 ms | 2.30× | yes |
| 2 × 3 | 259 ms | 3.25× | yes |
| 4 × 1 | 395 ms | 2.13× | yes |
| 4 × 3 | 225 ms | 3.74× | yes |

MPI communication (Scatter + Gather) took about 40–60 ms here. Between real computers the network is slower, so communication takes a bigger share. That is the main trade-off of distributed computing.
