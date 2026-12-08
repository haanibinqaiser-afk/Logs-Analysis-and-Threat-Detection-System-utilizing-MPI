package ltde;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Reads the logs of a LINUX agent: the classic log files (auth.log / secure for logins and sudo, syslog / messages,
 * kern.log, Apache and Nginx access logs), or - on systems that only keep the systemd journal - journalctl.
 * Plus the watch folder, like on Windows. The Parser understands both the classic syslog time ("Dec 10 06:55:46")
 * and the ISO time newer systems write ("2026-12-08T10:15:02+00:00").
 * <p>
 * The whole history is read by the computer's first rank in the "newest" history round (log files have no index by
 * time, so they are not split further); live rounds then read only the lines added since (like "tail -f").
 * Reading auth.log needs root or membership of the "adm" group; the agent reports it if access is denied.
 */
final class LinuxCollector extends Collector {
    private static final String[][] FILES = {
            {"/var/log/auth.log", "auth.log"}, {"/var/log/secure", "secure"}, {"/var/log/syslog", "syslog"},
            {"/var/log/messages", "messages"}, {"/var/log/kern.log", "kern.log"},
            {"/var/log/apache2/access.log", "apache access.log"}, {"/var/log/nginx/access.log", "nginx access.log"},
            {"/var/log/httpd/access_log", "httpd access_log"}};

    /** journalctl's bookmark: live rounds continue after it. */
    private volatile String journalCursor;

    @Override
    public List<Batch> history(int slice, int slices, int threads, boolean collector, String newerThan, String olderThan, boolean raw) throws Exception {
        if (slice != 0 || olderThan != null) return List.of();     // files are read once, in the newest round, by one rank
        List<Job> jobs = new ArrayList<>();
        boolean classic = false;
        for (String[] f : FILES) {
            Path p = Path.of(f[0]);
            if (!Files.exists(p)) continue;
            if (f[1].matches("auth.log|secure|syslog|messages")) classic = true;
            if (!Files.isReadable(p)) {
                sourceState.put(f[1], "needs root or the adm group");
                notes.add(f[1] + " needs root (or the 'adm' group)");
                continue;
            }
            Path rotated = Path.of(f[0] + ".1");                      // yesterday's part, if logrotate already ran
            jobs.add(() -> {
                List<String> lines = new ArrayList<>();
                if (Files.isReadable(rotated)) lines.addAll(Files.readAllLines(rotated, StandardCharsets.UTF_8));
                lines.addAll(readNewLines(p));                         // also sets the bookmark for the live rounds
                sourceState.put(f[1], "");
                return new Batch(f[1], lines);
            });
        }
        if (!classic && hasJournal()) jobs.add(() -> new Batch("journal", journal(List.of("--since", "30 days ago"))));
        if (collector) addWatchFolderJobs(jobs);
        return run(jobs, Math.max(threads, jobs.size()));
    }

    @Override
    public List<Batch> collectNew(int threads) throws Exception {
        List<Job> jobs = new ArrayList<>();
        for (String[] f : FILES) {
            Path p = Path.of(f[0]);
            if (Files.isReadable(p)) jobs.add(() -> new Batch(f[1], readNewLines(p)));
        }
        if (journalCursor != null) jobs.add(() -> new Batch("journal", journal(List.of("--after-cursor=" + journalCursor))));
        addWatchFolderJobs(jobs);
        return run(jobs, Math.max(threads, jobs.size()));
    }

    @Override
    public Map<Long, String> render(String channel, long[] recordIds) {
        return Map.of();                                          // Linux lines are always complete text
    }

    private static boolean hasJournal() {
        try {
            Process p = new ProcessBuilder("journalctl", "--version").redirectErrorStream(true).start();
            p.getInputStream().readAllBytes();
            return p.waitFor(10, TimeUnit.SECONDS) && p.exitValue() == 0;
        } catch (Exception e) {
            return false;
        }
    }

    /** Runs journalctl in the ISO time format and remembers the cursor for the next live round. */
    private List<String> journal(List<String> range) throws Exception {
        List<String> cmd = new ArrayList<>(List.of("journalctl", "-o", "short-iso", "--no-pager", "--show-cursor", "-q"));
        cmd.addAll(range);
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        List<String> out = new ArrayList<>();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            for (String l; (l = r.readLine()) != null; ) {
                if (l.startsWith("-- cursor: ")) journalCursor = l.substring(11).trim();
                else if (!l.isBlank() && !l.startsWith("-- ")) out.add(l);
            }
        }
        p.waitFor(60, TimeUnit.SECONDS);
        sourceState.put("journal", out.isEmpty() && journalCursor == null ? "no access (add the user to systemd-journal)" : "");
        return out;
    }
}
