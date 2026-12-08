package ltde;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Persistence (SOC server only): an embedded H2 database in the LTDE folder (data\ltde.mv.db), so nothing is lost
 * when LTDE is closed:
 * <ul>
 *   <li><b>alerts</b> with the analyst's work on them (status, assignee, notes) - found again after a restart, an
 *       alert keeps its status because its ID is built from its content;</li>
 *   <li><b>events</b>: every log line, so imported files and computers that are not connected today can still be
 *       searched (live computers' logs are read from Windows again anyway); kept for 90 days;</li>
 *   <li><b>actions</b>: an audit trail of every response action (who, what, where, result).</li>
 * </ul>
 * Writing happens on one background thread, so the window never waits for the disk.
 * Simulated stress-test devices are never saved.
 */
final class Db {
    static final long KEEP_DAYS = 90;
    private final Connection con;
    private final ExecutorService writer = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "database writer");
        t.setDaemon(true);
        return t;
    });
    private final Set<String> knownAlerts = java.util.concurrent.ConcurrentHashMap.newKeySet();
    private final Consumer<String> onError;

    private Db(Connection con, Consumer<String> onError) throws Exception {
        this.con = con;
        this.onError = onError;
        try (Statement s = con.createStatement()) {
            s.execute("CREATE TABLE IF NOT EXISTS alerts(id VARCHAR(32) PRIMARY KEY, time BIGINT, device VARCHAR(1000), title VARCHAR(300),"
                    + " severity VARCHAR(10), tactic VARCHAR(60), technique VARCHAR(20), who VARCHAR(300), details VARCHAR(400),"
                    + " explanation VARCHAR(2000), advice VARCHAR(2000), rule VARCHAR(200), threat VARCHAR(40), status VARCHAR(20),"
                    + " assignee VARCHAR(100), notes CLOB)");
            s.execute("CREATE TABLE IF NOT EXISTS events(k VARCHAR(40) PRIMARY KEY, time BIGINT, device VARCHAR(300), source VARCHAR(200),"
                    + " format VARCHAR(20), level VARCHAR(10), event_id VARCHAR(100), ip VARCHAR(100), usr VARCHAR(200),"
                    + " message VARCHAR(8000), record_id BIGINT, channel VARCHAR(200), raw BOOLEAN, tag VARCHAR(20))");
            s.execute("CREATE INDEX IF NOT EXISTS events_device_time ON events(device, time)");
            s.execute("CREATE TABLE IF NOT EXISTS actions(time BIGINT, device VARCHAR(300), action VARCHAR(40), target VARCHAR(300),"
                    + " result VARCHAR(2000), analyst VARCHAR(100))");
            s.execute("DELETE FROM events WHERE time < " + (System.currentTimeMillis() - KEEP_DAYS * 86_400_000L));
            try (ResultSet r = s.executeQuery("SELECT id FROM alerts")) {
                while (r.next()) knownAlerts.add(r.getString(1));
            }
        }
    }

    /** Opens (or creates) the database in the folder. Returns null if H2 is not available or the file is locked. */
    static Db open(Path folder, Consumer<String> onError) {
        try {
            Files.createDirectories(folder);
            Class.forName("org.h2.Driver");
            String url = "jdbc:h2:file:" + folder.toAbsolutePath().resolve("ltde").toString().replace('\\', '/')
                    + ";DB_CLOSE_ON_EXIT=FALSE;MAX_COMPACT_TIME=2000";
            return new Db(DriverManager.getConnection(url, "ltde", ""), onError);
        } catch (Throwable e) {
            onError.accept("Database not available (" + e.getMessage() + ") - LTDE works, but nothing is saved.");
            return null;
        }
    }

    // ------------------------------------------------------------------ alerts

    /** All saved alerts, newest last, with their status, assignee and notes. */
    synchronized List<Alert> loadAlerts() {
        List<Alert> out = new ArrayList<>();
        try (Statement s = con.createStatement(); ResultSet r = s.executeQuery(
                "SELECT time, device, title, severity, tactic, technique, who, details, explanation, advice, rule, threat, status,"
                        + " assignee, notes FROM alerts ORDER BY time")) {
            while (r.next()) {
                Threat threat = null;
                try {
                    if (r.getString(12) != null) threat = Threat.valueOf(r.getString(12));
                } catch (IllegalArgumentException ignored) { }
                Alert a = new Alert(r.getLong(1), r.getString(2), threat, r.getString(7), r.getString(8), r.getString(3),
                        Threat.Severity.valueOf(r.getString(4)), r.getString(5), r.getString(6), r.getString(9), r.getString(10), r.getString(11));
                a.status = Alert.Status.valueOf(r.getString(13));
                a.assignee = r.getString(14) == null ? "" : r.getString(14);
                a.notes = r.getString(15) == null ? "" : r.getString(15);
                out.add(a);
            }
        } catch (Exception e) {
            onError.accept("Could not read saved alerts: " + e.getMessage());
        }
        return out;
    }

    /** Is this alert already in the database? (Then the saved one, with its status, is used.) */
    boolean knows(Alert a) {
        return knownAlerts.contains(a.id());
    }

    /** Saves new alerts (in the background). */
    void saveAlerts(Collection<Alert> alerts) {
        List<Alert> fresh = new ArrayList<>();
        for (Alert a : alerts) if (knownAlerts.add(a.id())) fresh.add(a);
        if (fresh.isEmpty()) return;
        writer.submit(() -> {
            synchronized (this) {
                try (PreparedStatement p = con.prepareStatement("MERGE INTO alerts KEY(id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")) {
                    for (Alert a : fresh) {
                        p.setString(1, a.id());
                        p.setLong(2, a.time);
                        p.setString(3, cut(a.device, 1000));
                        p.setString(4, cut(a.title, 300));
                        p.setString(5, a.severity.name());
                        p.setString(6, a.tactic);
                        p.setString(7, a.technique);
                        p.setString(8, cut(a.who, 300));
                        p.setString(9, cut(a.details, 400));
                        p.setString(10, cut(a.explanation, 2000));
                        p.setString(11, cut(a.advice, 2000));
                        p.setString(12, a.rule);
                        p.setString(13, a.threat == null ? null : a.threat.name());
                        p.setString(14, a.status.name());
                        p.setString(15, a.assignee);
                        p.setString(16, a.notes);
                        p.addBatch();
                    }
                    p.executeBatch();
                } catch (Exception e) {
                    onError.accept("Could not save alerts: " + e.getMessage());
                }
            }
        });
    }

    /** Saves the analyst's work on an alert (status, assignee, notes). */
    void updateAlert(Alert a) {
        String status = a.status.name(), assignee = a.assignee, notes = a.notes, id = a.id();
        writer.submit(() -> {
            synchronized (this) {
                try (PreparedStatement p = con.prepareStatement("UPDATE alerts SET status=?, assignee=?, notes=? WHERE id=?")) {
                    p.setString(1, status);
                    p.setString(2, assignee);
                    p.setString(3, notes);
                    p.setString(4, id);
                    p.executeUpdate();
                } catch (Exception e) {
                    onError.accept("Could not save the alert's status: " + e.getMessage());
                }
            }
        });
    }

    // ------------------------------------------------------------------ events

    /** Saves log lines (in the background; a line that is already saved is not stored twice). */
    void saveEvents(List<LogEvent> events) {
        if (events.isEmpty()) return;
        List<LogEvent> copy = new ArrayList<>(events);
        writer.submit(() -> {
            synchronized (this) {
                try (PreparedStatement p = con.prepareStatement("MERGE INTO events KEY(k) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")) {
                    int n = 0;
                    for (LogEvent e : copy) {
                        p.setString(1, key(e));
                        p.setLong(2, e.time);
                        p.setString(3, cut(e.device, 300));
                        p.setString(4, cut(e.source, 200));
                        p.setString(5, e.format);
                        p.setString(6, e.level.name());
                        p.setString(7, cut(e.eventId, 100));
                        p.setString(8, cut(e.ip, 100));
                        p.setString(9, cut(e.user, 200));
                        p.setString(10, cut(e.message, 8000));
                        p.setLong(11, e.recordId);
                        p.setString(12, cut(e.channel, 200));
                        p.setBoolean(13, e.raw);
                        p.setString(14, e.tag);
                        p.addBatch();
                        if (++n % 2000 == 0) p.executeBatch();
                    }
                    p.executeBatch();
                } catch (Exception ex) {
                    onError.accept("Could not save logs: " + ex.getMessage());
                }
            }
        });
    }

    /** Updates the message of an event that was loaded raw and has now been rendered. */
    void updateMessage(LogEvent e) {
        String k = key(e), msg = cut(e.message, 8000);
        writer.submit(() -> {
            synchronized (this) {
                try (PreparedStatement p = con.prepareStatement("UPDATE events SET message=?, raw=FALSE WHERE k=?")) {
                    p.setString(1, msg);
                    p.setString(2, k);
                    p.executeUpdate();
                } catch (Exception ignored) { }
            }
        });
    }

    /**
     * Saved logs of devices that are NOT read live in this session (imported files, computers not connected today),
     * newest first, at most {@code limit}.
     */
    synchronized List<LogEvent> loadEventsExcept(Set<String> liveDevices, int limit) {
        List<LogEvent> out = new ArrayList<>();
        try (Statement s = con.createStatement(); ResultSet r = s.executeQuery(
                "SELECT time, device, source, format, level, event_id, ip, usr, message, record_id, channel, raw, tag FROM events"
                        + " ORDER BY time DESC LIMIT " + Math.max(1, limit * 2))) {
            while (r.next() && out.size() < limit) {
                if (liveDevices.contains(r.getString(2))) continue;
                LogEvent e = new LogEvent();
                e.time = r.getLong(1);
                e.device = r.getString(2);
                e.source = r.getString(3);
                e.format = r.getString(4);
                e.level = LogEvent.Level.valueOf(r.getString(5));
                e.eventId = r.getString(6) == null ? "" : r.getString(6);
                e.ip = r.getString(7);
                e.user = r.getString(8);
                e.message = r.getString(9) == null ? "" : r.getString(9);
                e.recordId = r.getLong(10);
                e.channel = r.getString(11);
                e.raw = r.getBoolean(12);
                e.tag = r.getString(13);
                out.add(e);
            }
        } catch (Exception e) {
            onError.accept("Could not read saved logs: " + e.getMessage());
        }
        return out;
    }

    /** Number of saved logs and alerts, for the status line. */
    synchronized long[] counts() {
        try (Statement s = con.createStatement();
             ResultSet a = s.executeQuery("SELECT (SELECT COUNT(*) FROM events), (SELECT COUNT(*) FROM alerts), (SELECT COUNT(*) FROM actions)")) {
            a.next();
            return new long[]{a.getLong(1), a.getLong(2), a.getLong(3)};
        } catch (Exception e) {
            return new long[3];
        }
    }

    // ------------------------------------------------------------------ response actions (audit trail)

    void logAction(String device, String action, String target, String result, String analyst) {
        long now = System.currentTimeMillis();
        writer.submit(() -> {
            synchronized (this) {
                try (PreparedStatement p = con.prepareStatement("INSERT INTO actions VALUES(?,?,?,?,?,?)")) {
                    p.setLong(1, now);
                    p.setString(2, cut(device, 300));
                    p.setString(3, action);
                    p.setString(4, cut(target, 300));
                    p.setString(5, cut(result, 2000));
                    p.setString(6, cut(analyst, 100));
                    p.executeUpdate();
                } catch (Exception e) {
                    onError.accept("Could not save the action: " + e.getMessage());
                }
            }
        });
    }

    /** The last response actions, newest first: {time, device, action, target, result, analyst}. */
    synchronized List<String[]> actions(int limit) {
        List<String[]> out = new ArrayList<>();
        try (Statement s = con.createStatement(); ResultSet r = s.executeQuery(
                "SELECT time, device, action, target, result, analyst FROM actions ORDER BY time DESC LIMIT " + limit)) {
            while (r.next()) out.add(new String[]{SocWindow.time(r.getLong(1)), r.getString(2), r.getString(3), r.getString(4), r.getString(5), r.getString(6)});
        } catch (Exception ignored) { }
        return out;
    }

    /** Waits for pending writes (at most a few seconds) and closes the database. */
    void close() {
        writer.shutdown();
        try {
            writer.awaitTermination(15, TimeUnit.SECONDS);
            synchronized (this) {
                con.close();
            }
        } catch (Exception ignored) { }
    }

    /** The unique key of a log line: Windows events by log + record number, other lines by their content. */
    static String key(LogEvent e) {
        String text = e.recordId > 0 ? e.device + "|" + e.channel + "|" + e.recordId
                : e.device + "|" + e.source + "|" + e.time + "|" + e.eventId + "|" + e.message;
        try {
            byte[] h = MessageDigest.getInstance("SHA-1").digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 16; i++) sb.append(String.format("%02x", h[i]));
            return sb.toString();
        } catch (Exception ex) {
            return Integer.toHexString(text.hashCode());
        }
    }

    private static String cut(String s, int max) {
        return s == null ? null : s.length() <= max ? s : s.substring(0, max);
    }
}
