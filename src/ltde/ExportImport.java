package ltde;

import java.io.BufferedWriter;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

/**
 * Export of logs and alerts, and preparing files for import.
 * <ul>
 *   <li>CSV  - opens in Excel, good for reports.</li>
 *   <li>JSON Lines - one log per line; this format can be IMPORTED back into LTDE (on any machine).</li>
 * </ul>
 * Importing itself is done by {@link Cluster#analyze}: the file is split between the MPI processes.
 */
public final class ExportImport {
    private ExportImport() {}

    /** Writes logs as a CSV file (opens in Excel). Returns the number of rows written. */
    public static int logsToCsv(Path file, List<LogEvent> logs) throws Exception {
        try (BufferedWriter w = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
            w.write("time,device,source,level,event,ip,user,message\n");
            for (LogEvent e : logs) {
                w.write(String.join(",", Instant.ofEpochMilli(e.time).toString(), csv(e.device), csv(e.source), e.level.name(),
                        csv(e.eventId), csv(e.ip), csv(e.user), csv(e.message)) + "\n");
            }
        }
        return logs.size();
    }

    /** Writes logs as JSON Lines (one log per line). The format and device are kept, so the file can be imported again. */
    public static int logsToJson(Path file, List<LogEvent> logs) throws Exception {
        try (BufferedWriter w = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
            for (LogEvent e : logs) {
                w.write("{\"time\":" + e.time + ",\"device\":" + json(e.device) + ",\"format\":" + json(e.format) + ",\"source\":" + json(e.source)
                        + ",\"level\":\"" + e.level + "\",\"event\":" + json(e.eventId) + ",\"ip\":" + json(e.ip)
                        + ",\"user\":" + json(e.user) + ",\"msg\":" + json(e.message) + "}\n");
            }
        }
        return logs.size();
    }

    /** Writes alerts as a CSV file, including the advice for each threat. */
    public static int alertsToCsv(Path file, List<Alert> alerts) throws Exception {
        try (BufferedWriter w = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
            w.write("time,device,severity,threat,tactic,technique,status,assignee,who,details,advice,notes\n");
            for (Alert a : alerts) {
                w.write(String.join(",", Instant.ofEpochMilli(a.time).toString(), csv(a.device), a.severity.name(),
                        csv(a.title), csv(a.tactic), csv(a.technique), a.status.name(), csv(a.assignee), csv(a.who),
                        csv(a.details), csv(a.advice), csv(a.notes)) + "\n");
            }
        }
        return alerts.size();
    }

    /**
     * Real log samples are small, which is too little to measure a speed-up. This writes a new file that
     * repeats the real file {@code times} times (the lines stay real, they are just repeated).
     */
    public static Path biggerCopy(Path source, int times) throws Exception {
        String name = source.getFileName().toString().replaceAll("\\.[^.]*$", "");
        Path target = source.resolveSibling(name + "_x" + times + ".log");
        byte[] data = Files.readAllBytes(source);
        boolean endsWithNewline = data.length > 0 && data[data.length - 1] == '\n';
        try (OutputStream out = Files.newOutputStream(target)) {
            for (int i = 0; i < times; i++) {
                out.write(data);
                if (!endsWithNewline) out.write('\n');
            }
        }
        return target;
    }

    /** Reads a whole file into memory (used by Import and the speed test). */
    public static byte[] read(Path file) throws Exception {
        try (InputStream in = Files.newInputStream(file)) {
            return in.readAllBytes();
        }
    }

    /** Puts a value in quotes for CSV and doubles any quotes inside it. */
    private static String csv(String s) {
        if (s == null) return "";
        return "\"" + s.replace("\"", "\"\"") + "\"";
    }

    /** Turns a value into a JSON string, escaping backslashes, quotes and line breaks. */
    private static String json(String s) {
        if (s == null) return "null";
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n") + "\"";
    }
}
