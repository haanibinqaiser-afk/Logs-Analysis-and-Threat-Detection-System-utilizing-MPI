package ltde;

import java.io.InputStreamReader;
import java.io.RandomAccessFile;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Stream;

/**
 * Reads the REAL logs of the Windows computer this process runs on:
 * <ul>
 *   <li>Windows event logs: System, Application, Security, Defender, PowerShell, Task Scheduler, Firewall and
 *       Remote Desktop (read with Windows' built-in wevtutil tool)</li>
 *   <li>every *.log / *.txt / *.jsonl file put in the "watch" folder</li>
 * </ul>
 * There is no limit on the number of logs. Two ways of reading:
 * <ul>
 *   <li>{@link #history}: the WHOLE history of every log. The MPI processes on one computer share it: each takes a
 *       slice of the record numbers, and splits its slice again between its threads (several wevtutil runs at once).</li>
 *   <li>{@link #collectNew}: live rounds - only records newer than the last one seen.</li>
 * </ul>
 */
public class Collector {
    /** The collector for the operating system this process runs on (Windows event logs, or Linux log files). */
    public static Collector forThisOs() {
        return DeviceInfo.isWindows() ? new Collector() : new LinuxCollector();
    }

    /** Lines read from one source. */
    public record Batch(String source, List<String> lines) {}

    private static final String[][] WINDOWS_LOGS = {
            {"System", "System"}, {"Application", "Application"}, {"Security", "Security"},
            {"Microsoft-Windows-Windows Defender/Operational", "Defender"},
            {"Microsoft-Windows-PowerShell/Operational", "PowerShell"},
            {"Microsoft-Windows-TaskScheduler/Operational", "Task Scheduler"},
            {"Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "Firewall"},
            {"Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", "Remote Desktop"},
            {"Microsoft-Windows-Sysmon/Operational", "Sysmon"}};    // only if Sysmon (Sysinternals) is installed

    public static final Path WATCH_FOLDER = Path.of("watch");

    private final Map<String, Long> lastRecord = new ConcurrentHashMap<>();   // Windows log -> last record number read
    protected final Map<Path, Long> filePosition = new ConcurrentHashMap<>();   // file -> bytes already read
    protected final Set<String> notes = ConcurrentHashMap.newKeySet();          // e.g. "Security log needs administrator rights"
    protected final Map<String, String> sourceState = new ConcurrentHashMap<>(); // source -> "" (ok) or a short reason
    private final Set<String> skip = ConcurrentHashMap.newKeySet();           // logs that cannot be read: not asked again

    protected interface Job {
        Batch call() throws Exception;
    }

    // ------------------------------------------------------------------ whole history (shared by the ranks of one computer)

    /**
     * Reads this rank's share of the whole history of every log.
     *
     * @param slice     which part this rank takes (0 .. slices-1) - every MPI process on the computer takes a different part
     * @param slices    how many MPI processes share this computer's logs
     * @param threads   how many wevtutil readers this rank runs at the same time
     * @param collector true for the computer's collecting rank: it also reads the watch folder and continues live afterwards
     * @param newerThan only events at or after this time (ISO UTC, e.g. 2026-12-06T18:00:00.000Z); null = no limit
     * @param olderThan only events before this time; null = up to now. The round with olderThan == null is the NEWEST
     *                  part: only that round sets the live bookmark and reads the watch folder.
     */
    public List<Batch> history(int slice, int slices, int threads, boolean collector, String newerThan, String olderThan, boolean raw) throws Exception {
        boolean newest = olderThan == null;
        String time = (newerThan == null ? "" : " and TimeCreated[@SystemTime>='" + newerThan + "']")
                + (olderThan == null ? "" : " and TimeCreated[@SystemTime<'" + olderThan + "']");
        List<Job> jobs = new ArrayList<>();
        for (String[] log : WINDOWS_LOGS) {
            if (skip.contains(log[0])) continue;
            long[] info = logInfo(log[0]);                    // {oldest record number, number of records}
            if (info == null || info[0] < 0) {                // log does not exist, or Windows refuses it (needs admin)
                if (collector) {
                    sourceState.put(log[1], info == null ? (log[1].equals("Sysmon") ? "not installed" : "not available") : "needs admin");
                    if (info != null) notes.add(log[1] + " log needs administrator rights");
                }
                skip.add(log[0]);
                continue;
            }
            long first = info[0], count = info[1], end = first + count;   // record numbers first .. end-1
            if (collector && newest) lastRecord.put(log[0], end - 1);   // live rounds continue after the newest record of now
            if (count == 0) {
                if (collector) sourceState.put(log[1], isSwitchedOff(log[0]) ? "switched off in Windows" : "");
                continue;
            }
            long from = first + count * slice / slices, to = first + count * (slice + 1) / slices;   // this rank's part
            for (int t = 0; t < threads; t++) {               // split it again between this rank's threads
                long a = from + (to - from) * t / threads, b = from + (to - from) * (t + 1) / threads;
                if (b > a) jobs.add(() -> new Batch(log[1], query(log[0], log[1], collector,
                        "/q:*[System[EventRecordID>=" + a + " and EventRecordID<" + b + time + "]]", raw)));
            }
        }
        if (collector && newest) addWatchFolderJobs(jobs);
        return run(jobs, threads);
    }

    // ------------------------------------------------------------------ live rounds (collecting rank only)

    /** Reads every record added since the last round (no limit), plus new lines in the watch folder. */
    public List<Batch> collectNew(int threads) throws Exception {
        List<Job> jobs = new ArrayList<>();
        for (String[] log : WINDOWS_LOGS) {
            if (skip.contains(log[0])) continue;
            Long last = lastRecord.get(log[0]);
            if (last == null) {                               // never read before (device ticked later): read its whole history
                jobs.addAll(historyJobs(log, threads));
            } else {
                jobs.add(() -> new Batch(log[1], query(log[0], log[1], true, "/q:*[System[EventRecordID>" + last + "]]", false)));
            }
        }
        addWatchFolderJobs(jobs);
        return run(jobs, Math.max(threads, jobs.size()));
    }

    /** Jobs that read the whole history of ONE log with several threads (used when a device is ticked later and was never read before). */
    private List<Job> historyJobs(String[] log, int threads) {
        List<Job> jobs = new ArrayList<>();
        long[] info = logInfo(log[0]);
        if (info == null || info[0] < 0) {
            sourceState.put(log[1], info == null ? (log[1].equals("Sysmon") ? "not installed" : "not available") : "needs admin");
            if (info != null) notes.add(log[1] + " log needs administrator rights");
            skip.add(log[0]);
            return jobs;
        }
        long first = info[0], count = info[1];
        lastRecord.put(log[0], first + count - 1);
        if (count == 0) sourceState.put(log[1], isSwitchedOff(log[0]) ? "switched off in Windows" : "");
        for (int t = 0; t < threads && count > 0; t++) {
            long a = first + count * t / threads, b = first + count * (t + 1) / threads;
            if (b > a) jobs.add(() -> new Batch(log[1], query(log[0], log[1], true,
                    "/q:*[System[EventRecordID>=" + a + " and EventRecordID<" + b + "]]", false)));
        }
        return jobs;
    }

    // ------------------------------------------------------------------ helpers

    /** Adds one job per *.log / *.txt / *.jsonl file in the watch folder; each job reads that file's new lines. */
    protected void addWatchFolderJobs(List<Job> jobs) throws Exception {
        Files.createDirectories(WATCH_FOLDER);
        try (Stream<Path> s = Files.list(WATCH_FOLDER)) {
            s.filter(p -> p.toString().matches("(?i).*\\.(log|txt|jsonl)$"))
                    .forEach(p -> jobs.add(() -> new Batch(p.getFileName().toString(), readNewLines(p))));
        }
    }

    /** Runs the jobs on a thread pool ({@code threads} at a time) and returns their batches. */
    protected static List<Batch> run(List<Job> jobs, int threads) throws Exception {
        if (jobs.isEmpty()) return List.of();
        ExecutorService pool = Executors.newFixedThreadPool(Math.max(1, Math.min(threads, jobs.size())));
        try {
            List<Future<Batch>> futures = new ArrayList<>();
            for (Job j : jobs) futures.add(pool.submit(j::call));
            List<Batch> out = new ArrayList<>();
            for (Future<Batch> f : futures) out.add(f.get());
            return out;
        } finally {
            pool.shutdown();
        }
    }

    /** Problems found while reading (for example "Security log needs administrator rights"); shown on the Devices tab. */
    public List<String> notes() {
        return new ArrayList<>(notes);
    }

    /** The log sources of this computer and their state, e.g. "System", "Security (needs admin)". */
    public List<String> sources() {
        List<String> out = new ArrayList<>();
        sourceState.forEach((name, state) -> out.add(state.isEmpty() ? name : name + " (" + state + ")"));
        Collections.sort(out);
        return out;
    }

    /**
     * Runs one wevtutil query and returns one event per line. {@code raw} = Windows' plain XML (/f:xml) instead of
     * RenderedXml: about 5 times faster because Windows does not build the readable message text (measured:
     * 5,000 System events in 1.2 s instead of 5.6 s). The message is fetched later, only for the events a user opens
     * ({@link #render}).
     */
    private List<String> query(String log, String label, boolean report, String filter, boolean raw) throws Exception {
        Process p = new ProcessBuilder("wevtutil", "qe", log, raw ? "/f:xml" : "/f:RenderedXml", "/uni:true", filter).start();
        List<String> events = new ArrayList<>();
        StringBuilder sb = new StringBuilder();       // what is left over is wevtutil's message (e.g. "Access is denied")
        try (Reader r = new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_16LE)) {
            char[] buf = new char[65536];
            int n;
            while ((n = r.read(buf)) > 0) {
                sb.append(buf, 0, n);
                int end;
                while ((end = sb.indexOf("</Event>")) >= 0) {             // one complete event
                    int start = sb.indexOf("<Event");
                    events.add(sb.substring(Math.max(start, 0), end + 8).replace('\r', ' ').replace('\n', ' '));
                    sb.delete(0, end + 8);
                }
            }
        }
        String error = (sb + new String(p.getErrorStream().readAllBytes(), StandardCharsets.UTF_16LE)).toLowerCase(Locale.ROOT);
        int exit = p.waitFor();
        if (exit != 0 && events.isEmpty()) {
            boolean denied = exit == 5 || error.contains("denied");   // 5 = access denied (e.g. Security without admin rights)
            if (report) {
                if (denied) notes.add(label + " log needs administrator rights");
                sourceState.put(label, denied ? "needs admin" : "not available");
            }
            skip.add(log);                                // don't ask again every round (saves time)
            return List.of();
        }
        if (report) sourceState.putIfAbsent(label, "");
        if (report && "needs admin".equals(sourceState.get(label))) sourceState.put(label, "");
        return events;
    }

    /**
     * Fetches the readable message of some events of one log (they were loaded in the raw format).
     * Returns record number -> message.
     */
    public java.util.Map<Long, String> render(String channel, long[] recordIds) throws Exception {
        java.util.Map<Long, String> out = new java.util.HashMap<>();
        if (channel == null || recordIds == null || !channel.matches("[A-Za-z0-9 /_.-]+")) return out;
        for (int i = 0; i < recordIds.length; i += 40) {          // a few records per query (the query text has a length limit)
            StringBuilder q = new StringBuilder("/q:*[System[(");
            for (int k = i; k < Math.min(recordIds.length, i + 40); k++) {
                if (k > i) q.append(" or ");
                q.append("EventRecordID=").append(recordIds[k]);
            }
            q.append(")]]");
            for (String x : query(channel, channel, false, q.toString(), false)) {
                LogEvent e = Parser.parse(x, "", channel);
                if (e != null && e.recordId > 0) out.put(e.recordId, e.message);
            }
        }
        return out;
    }

    /** {oldest record number, number of records} of a log, from "wevtutil gli"; null if the log does not exist. */
    private static long[] logInfo(String log) {
        try {
            Process p = new ProcessBuilder("wevtutil", "gli", log).redirectErrorStream(true).start();
            String info = new String(p.getInputStream().readAllBytes());
            int exit = p.waitFor();
            if (exit == 5 || info.toLowerCase(Locale.ROOT).contains("denied")) return new long[]{-1, 0};   // access denied
            if (exit != 0) return null;
            return new long[]{number(info, "oldestRecordNumber"), number(info, "numberOfLogRecords")};
        } catch (Exception e) {
            return null;
        }
    }

    /** Reads the number after "key:" in wevtutil's text output (0 if it is missing). */
    private static long number(String text, String key) {
        int i = text.indexOf(key + ":");
        if (i < 0) return 0;
        String rest = text.substring(i + key.length() + 1).trim();
        int end = 0;
        while (end < rest.length() && Character.isDigit(rest.charAt(end))) end++;
        return end == 0 ? 0 : Long.parseLong(rest.substring(0, end));
    }

    /** Some logs (e.g. Task Scheduler) are turned off by default in Windows; "wevtutil gl" shows "enabled: false". */
    private static boolean isSwitchedOff(String log) {
        try {
            Process p = new ProcessBuilder("wevtutil", "gl", log).redirectErrorStream(true).start();
            String info = new String(p.getInputStream().readAllBytes());
            p.waitFor();
            return info.contains("enabled: false");
        } catch (Exception e) {
            return false;
        }
    }

    /** Lines added to a text file since the last call (the first time: the whole file), like "tail -f". */
    protected List<String> readNewLines(Path f) throws Exception {
        sourceState.put(f.getFileName().toString(), "");
        List<String> out = new ArrayList<>();
        try (RandomAccessFile raf = new RandomAccessFile(f.toFile(), "r")) {
            long size = raf.length();
            long pos = filePosition.getOrDefault(f, 0L);
            if (size < pos) pos = 0;                                  // file was replaced or cut
            byte[] data = new byte[(int) Math.min(size - pos, Integer.MAX_VALUE - 16)];
            raf.seek(pos);
            raf.readFully(data);
            int lastNewline = -1;
            for (int i = data.length - 1; i >= 0; i--) if (data[i] == '\n') { lastNewline = i; break; }
            if (lastNewline >= 0) {
                for (String line : new String(data, 0, lastNewline, StandardCharsets.UTF_8).split("\n")) {
                    if (!line.isBlank()) out.add(line.replace("\r", ""));
                }
                filePosition.put(f, pos + lastNewline + 1);           // keep an unfinished last line for next time
            } else {
                filePosition.put(f, pos);
            }
        }
        return out;
    }
}
