package ltde;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The SOC server's memory (rank 0 only): all devices, logs and alerts received from the agents.
 * The MPI thread never touches the Store: each round's results are handed to the GUI thread with
 * SwingUtilities.invokeLater, and the GUI thread adds and reads them. The methods are still synchronized
 * as a safety net, so the Store stays consistent even if it is ever used from another thread.
 * New logs and alerts are also given to the database ({@link Db}) and to the correlation rules ({@link Correlator}).
 */
public class Store {
    /** True once the oldest logs had to be dropped because Java's memory was almost full (there is no fixed limit). */
    public volatile boolean droppedForMemory;
    /** The database (null if it could not be opened). */
    volatile Db db;

    /** One row of the Devices table. */
    public static class Device {
        public String name, ip = "-", os = "-", ranks = "-", role, status = "Online", sources = "-";
        public String health = "Online";        // Online / Slow / Offline (from the MPI heartbeats)
        public long responseMs = -1;            // how long its last answer took
        public boolean selected = true, simulated;
        public long events, alerts, lastSeen;
        public int cores;
        final List<Integer> rankList = new ArrayList<>();
    }

    private final Map<String, Device> devices = new LinkedHashMap<>();
    private final ArrayDeque<LogEvent> events = new ArrayDeque<>();
    private final ArrayDeque<Alert> alerts = new ArrayDeque<>();
    private final Map<String, Alert> alertById = new HashMap<>();
    private final Map<String, Integer> failedLogins = new HashMap<>();       // attacker -> failed logins (all devices)
    private final Map<String, Set<String>> failedOn = new HashMap<>();       // attacker -> devices where it happened
    private final Map<String, Long> lastFail = new HashMap<>();              // attacker -> time of the latest failed login
    private final Set<String> bruteForceReported = new HashSet<>();
    private final Set<String> simulatedHosts = new HashSet<>();
    private final Correlator correlator = new Correlator();

    /** Builds the device list from what every MPI rank reported at start-up. */
    public synchronized void setDevices(DeviceInfo[] ranks) {
        for (DeviceInfo d : ranks) {
            Device row = devices.computeIfAbsent(d.host, h -> new Device());
            row.name = d.host;
            row.ip = d.ip;
            row.os = d.os;
            row.cores = d.cores;
            row.simulated = d.simulated;
            if (d.simulated) simulatedHosts.add(d.host);
            row.rankList.add(d.rank);
            row.ranks = row.ranks.equals("-") ? String.valueOf(d.rank) : row.ranks + ", " + d.rank;
            row.role = d.rank == Cluster.ROOT ? "SOC server + agent" : d.simulated ? "Simulated agent" : row.role == null ? "Agent" : row.role;
            if (d.collector && !d.admin && d.os.toLowerCase(Locale.ROOT).contains("win")) {
                row.status = "Online (not admin: no sign-in logs)";
            }
        }
    }

    /**
     * Loads what was saved in earlier sessions: all alerts with their status, and the logs of devices that are not
     * read live now (imported files, computers not connected today). Returns {logs, alerts} loaded.
     */
    public synchronized long[] loadSaved(Db db, int maxEvents) {
        this.db = db;
        if (db == null) return new long[2];
        Set<String> live = new HashSet<>(devices.keySet());
        List<LogEvent> old = db.loadEventsExcept(live, maxEvents);
        for (int i = old.size() - 1; i >= 0; i--) {                    // oldest first
            LogEvent e = old.get(i);
            events.addLast(e);
            Device d = device(e.device);
            d.events++;
            if (!live.contains(e.device) && d.role.equals("Imported file") && !e.device.startsWith("Imported: ")) {
                d.role = "Saved (not connected)";
                d.status = "Not connected in this session";
                d.health = "-";
            }
        }
        List<Alert> saved = db.loadAlerts();
        for (Alert a : saved) {
            alerts.addLast(a);
            alertById.put(a.id(), a);
            device(a.device.split(", ")[0]).alerts++;
            if (a.threat == Threat.BRUTE_FORCE) bruteForceReported.add(a.who);
        }
        return new long[]{old.size(), saved.size()};
    }

    /**
     * For loading the whole history: every usable rank on a SELECTED computer gets a part. Returns {slice, slices}:
     * rank r reads part slice[r] of slices[r] parts of its computer's logs (slices[r] = 0: not taking part).
     */
    public synchronized int[][] historySlices(DeviceInfo[] ranks, boolean[] usable) {
        int[] slice = new int[ranks.length], slices = new int[ranks.length];
        Map<String, List<Integer>> byHost = new LinkedHashMap<>();
        for (int r = 0; r < ranks.length; r++) if (usable == null || usable[r]) byHost.computeIfAbsent(ranks[r].host, h -> new ArrayList<>()).add(r);
        byHost.forEach((host, rs) -> {
            Device d = devices.get(host);
            if (d == null || !d.selected) return;
            for (int i = 0; i < rs.size(); i++) {
                slice[rs.get(i)] = i;
                slices[rs.get(i)] = rs.size();
            }
        });
        return new int[][]{slice, slices};
    }

    /** Which ranks should collect: the collecting rank of every SELECTED device. */
    public synchronized boolean[] collectMask(DeviceInfo[] ranks) {
        boolean[] mask = new boolean[ranks.length];
        for (int r = 0; r < ranks.length; r++) {
            Device d = devices.get(ranks[r].host);
            mask[r] = ranks[r].collector && d != null && d.selected;
        }
        return mask;
    }

    /** Copies the MPI health of every rank (Online / Slow / Offline, response time) into the device rows. */
    public synchronized void updateHealth(Cluster c) {
        for (Device d : devices.values()) {
            if (d.rankList.isEmpty()) continue;
            Cluster.State best = Cluster.State.OFFLINE;
            long ms = -1, seen = 0;
            for (int r : d.rankList) {
                if (c.state[r].ordinal() < best.ordinal()) best = c.state[r];
                ms = Math.max(ms, c.lastRoundMs[r]);
                seen = Math.max(seen, c.lastSign[r]);
            }
            if (d.rankList.contains(Cluster.ROOT)) best = Cluster.State.ONLINE;
            if (!d.health.startsWith("Offline - agent") || best != Cluster.State.OFFLINE) d.health = best.label;
            d.responseMs = ms;
            if (best != Cluster.State.OFFLINE && seen > d.lastSeen) d.lastSeen = seen;
        }
    }

    /** Marks offline devices whose agent answers again (they can be re-added by restarting the cluster). */
    public synchronized void markAgentBack(String host) {
        Device d = devices.get(host);
        if (d != null && d.health.startsWith("Offline")) d.health = "Offline - agent is back: press Restart cluster";
    }

    /** Names and addresses of devices that are offline (for checking whether their agent came back). */
    public synchronized Map<String, String> offlineDevices() {
        Map<String, String> out = new LinkedHashMap<>();
        for (Device d : devices.values()) if (d.health.startsWith("Offline") && !d.simulated) out.put(d.name, d.ip);
        return out;
    }

    /**
     * Adds the results of one MPI round. Also runs the cross-device rules: failed logins of the same attacker are
     * added up over ALL devices, and the correlation rules look at the new events and alerts together.
     * Returns the alerts that are new in this round.
     */
    public synchronized List<Alert> add(Analyzer.Result[] results, String importedFile) {
        return add(results, importedFile, false);
    }

    /**
     * Same as above. {@code older} = these logs are OLDER than everything stored (the history is loaded newest
     * first), so they are put in front of the stored ones and the "newest first" order stays correct.
     */
    public synchronized List<Alert> add(Analyzer.Result[] results, String importedFile, boolean older) {
        List<Alert> fresh = new ArrayList<>();
        long now = System.currentTimeMillis();
        if (importedFile != null) {
            Device d = devices.computeIfAbsent("Imported: " + importedFile, n -> new Device());
            d.name = "Imported: " + importedFile;
            d.role = "Imported file";
            d.status = "Imported";
            d.health = "-";
            d.lastSeen = now;
        }
        // put this round's logs and alerts in time order (different sources arrive in any order)
        List<LogEvent> newEvents = new ArrayList<>();
        List<Alert> newAlerts = new ArrayList<>();
        for (Analyzer.Result r : results) {
            if (r == null) continue;
            newEvents.addAll(r.events);
            newAlerts.addAll(r.alerts);
        }
        newEvents.sort(java.util.Comparator.comparingLong(e -> e.time));
        newAlerts.addAll(correlator.process(newEvents, newAlerts));        // time-window rules over several events
        newAlerts.sort(java.util.Comparator.comparingLong(a -> a.time));
        if (older) {                                     // oldest stays at the front of the deques
            java.util.Collections.reverse(newEvents);
            java.util.Collections.reverse(newAlerts);
        }
        for (LogEvent e : newEvents) {
            if (older) events.addFirst(e); else events.addLast(e);
            device(e.device).events++;
            if ("auth_fail".equals(e.tag)) lastFail.merge(Detector.attacker(e), e.time, Math::max);
        }
        for (Alert a : newAlerts) {
            if (!addAlert(a, older)) continue;
            fresh.add(a);
        }
        for (Analyzer.Result r : results) {
            if (r == null) continue;
            if (importedFile == null && (r.computeMs > 0 || r.lines > 0)) {     // this device took part in the round
                Device d = devices.get(r.host);
                if (d != null) {
                    d.lastSeen = now;
                    if (!r.notes.isEmpty()) d.status = "Online - " + String.join("; ", r.notes);
                    if (!r.sources.isEmpty()) d.sources = String.join(", ", r.sources);
                }
            }
            if (r.error != null && r.host != null && devices.containsKey(r.host)) devices.get(r.host).status = "Error: " + r.error;
            // first add up the failed logins of ALL processes (the rule below runs once they are all merged)
            r.failedLogins.forEach((who, n) -> {
                failedLogins.merge(who, n, Integer::sum);
                failedOn.computeIfAbsent(who, k -> new LinkedHashSet<>()).add(r.failedOn.getOrDefault(who, r.host));
            });
        }
        // cross-device password-guessing rule: one alert per attacker, using the merged total
        for (Map.Entry<String, Integer> f : failedLogins.entrySet()) {
            String who = f.getKey();
            if (f.getValue() >= Detector.BRUTE_FORCE_LIMIT && bruteForceReported.add(who)) {
                Set<String> where = failedOn.get(who);
                Alert a = new Alert(lastFail.getOrDefault(who, now), String.join(", ", where), Threat.BRUTE_FORCE, who,
                        f.getValue() + " failed logins" + (where.size() > 1 ? " on " + where.size() + " devices" : ""));
                if (addAlert(a, false)) fresh.add(a);
            }
        }
        if (db != null) {                                 // save (in the background), except simulated devices
            List<LogEvent> keep = new ArrayList<>(newEvents.size());
            for (LogEvent e : newEvents) if (!simulatedHosts.contains(e.device)) keep.add(e);
            db.saveEvents(keep);
            List<Alert> keepAlerts = new ArrayList<>();
            for (Alert a : fresh) if (!simulated(a)) keepAlerts.add(a);
            db.saveAlerts(keepAlerts);
        }
        // No fixed limit on logs. Only if Java's memory is almost full are the oldest logs dropped, so LTDE never crashes.
        Runtime rt = Runtime.getRuntime();
        while (!events.isEmpty() && rt.totalMemory() - rt.freeMemory() > rt.maxMemory() * 0.85) {
            for (int i = 0, n = Math.max(1, events.size() / 20); i < n && !events.isEmpty(); i++) events.removeFirst();
            droppedForMemory = true;
            System.gc();
        }
        return fresh;
    }

    /** Adds an alert unless the same alert is already stored (e.g. saved in an earlier session). */
    private boolean addAlert(Alert a, boolean older) {
        if (alertById.containsKey(a.id())) return false;
        alertById.put(a.id(), a);
        if (older) alerts.addFirst(a); else alerts.addLast(a);
        for (String dev : a.device.split(", ")) if (!dev.isBlank()) device(dev).alerts++;
        return true;
    }

    private boolean simulated(Alert a) {
        for (String dev : a.device.split(", ")) if (simulatedHosts.contains(dev)) return true;
        return false;
    }

    /** The device row with that name; created if it does not exist yet (for example for an imported file). */
    private Device device(String name) {
        return devices.computeIfAbsent(name, n -> {
            Device d = new Device();
            d.name = n;
            d.role = "Imported file";
            d.status = "Imported";
            d.health = "-";
            return d;
        });
    }

    /** A copy of all device rows (for the Devices tab and the device drop-downs). */
    public synchronized List<Device> devices() {
        return new ArrayList<>(devices.values());
    }

    /** Ticks or unticks one device. */
    public synchronized void select(String name, boolean on) {
        Device d = devices.get(name);
        if (d != null) d.selected = on;
    }

    /** Ticks or unticks all devices. */
    public synchronized void selectAll(boolean on) {
        devices.values().forEach(d -> d.selected = on);
    }

    /** True if this device's logs should be shown (the device is ticked). */
    private boolean visible(String device) {
        Device d = devices.get(device);
        return d == null || d.selected;
    }

    /**
     * Logs of the selected devices, newest first.
     *
     * @param minLevel lowest level to show
     * @param search   text to look for (empty = everything)
     * @param limit    maximum number of rows to return
     * @param matches  out: matches[0] = how many logs match in total
     */
    public synchronized List<LogEvent> logs(LogEvent.Level minLevel, String search, int limit, long[] matches) {
        return logs(minLevel, search, limit, matches, null);
    }

    /** Same as above; {@code onlyDevice} = show just that one device (null = all ticked devices). */
    public synchronized List<LogEvent> logs(LogEvent.Level minLevel, String search, int limit, long[] matches, String onlyDevice) {
        String q = search.toLowerCase(Locale.ROOT).trim();
        List<LogEvent> out = new ArrayList<>();
        long count = 0;
        for (Iterator<LogEvent> it = events.descendingIterator(); it.hasNext(); ) {
            LogEvent e = it.next();
            if (onlyDevice != null ? !onlyDevice.equals(e.device) : !visible(e.device)) continue;
            if (e.level.ordinal() < minLevel.ordinal()) continue;
            if (!q.isEmpty() && !(e.message.toLowerCase(Locale.ROOT).contains(q) || e.source.toLowerCase(Locale.ROOT).contains(q)
                    || e.eventId.contains(q) || (e.ip != null && e.ip.contains(q)) || (e.user != null && e.user.toLowerCase(Locale.ROOT).contains(q)))) continue;
            count++;
            if (out.size() < limit) out.add(e);
        }
        if (matches != null) matches[0] = count;
        return out;
    }

    /** Alerts of the selected devices, newest first. */
    public synchronized List<Alert> alerts(Threat.Severity minSeverity, String search) {
        return alerts(minSeverity, search, null, null);
    }

    /**
     * Alerts at or above a severity that match the search, newest first. onlyDevice = one device, or null for all
     * ticked devices; status = "open" (not resolved / false positive), one Status name, or null for all.
     */
    public synchronized List<Alert> alerts(Threat.Severity minSeverity, String search, String onlyDevice, String status) {
        String q = search.toLowerCase(Locale.ROOT).trim();
        List<Alert> out = new ArrayList<>();
        for (Iterator<Alert> it = alerts.descendingIterator(); it.hasNext(); ) {
            Alert a = it.next();
            boolean shown = false;
            for (String dev : a.device.split(", ")) shown |= onlyDevice != null ? onlyDevice.equals(dev) : visible(dev);
            if (!shown || a.severity.ordinal() < minSeverity.ordinal()) continue;
            if (status != null && (status.equals("open") ? !a.status.open() : !a.status.name().equals(status))) continue;
            if (!q.isEmpty() && !(a.details.toLowerCase(Locale.ROOT).contains(q) || a.who.toLowerCase(Locale.ROOT).contains(q)
                    || a.title.toLowerCase(Locale.ROOT).contains(q) || a.technique.toLowerCase(Locale.ROOT).contains(q)
                    || a.tactic.toLowerCase(Locale.ROOT).contains(q))) continue;
            out.add(a);
        }
        return out;
    }

    /** How many alerts of each kind each device has: key "device|title" (used for the risk score). */
    public synchronized Map<String, Integer> repeatCounts() {
        Map<String, Integer> m = new HashMap<>();
        for (Alert a : alerts) m.merge(a.device + "|" + a.title, 1, Integer::sum);
        return m;
    }

    /** Risk of one alert (see {@link Risk}). */
    public Risk risk(Alert a) {
        return Risk.of(a, repeatCounts().getOrDefault(a.device + "|" + a.title, 1));
    }

    /**
     * The evidence of an alert: logs of its device(s) around its time that involve the same address / user or contain
     * its evidence text, newest first.
     */
    public synchronized List<LogEvent> evidence(Alert a, int max) {
        Set<String> devs = new HashSet<>(List.of(a.device.split(", ")));
        String who = a.who == null || a.who.equals("-") ? null : a.who.replaceAll(" on .*", "").toLowerCase(Locale.ROOT);
        String snippet = a.details.length() > 40 ? a.details.substring(0, 40).toLowerCase(Locale.ROOT) : a.details.toLowerCase(Locale.ROOT);
        long from = a.time - 30 * 60_000L, to = a.time + 5 * 60_000L;
        List<LogEvent> out = new ArrayList<>();
        for (Iterator<LogEvent> it = events.descendingIterator(); it.hasNext() && out.size() < max; ) {
            LogEvent e = it.next();
            if (!devs.contains(e.device)) continue;
            String m = e.message.toLowerCase(Locale.ROOT);
            boolean sameText = !snippet.isBlank() && m.contains(snippet);
            boolean near = e.time >= from && e.time <= to;
            boolean sameWho = who != null && ((e.ip != null && e.ip.equalsIgnoreCase(who)) || (e.user != null && e.user.equalsIgnoreCase(who))
                    || m.contains(who));
            if (sameText || (near && sameWho)) out.add(e);
        }
        return out;
    }

    /** Alerts raised by (or about) this log line. */
    public synchronized List<Alert> alertsFor(LogEvent e) {
        List<Alert> out = new ArrayList<>();
        String m = e.message.toLowerCase(Locale.ROOT);
        for (Alert a : alerts) {
            if (!List.of(a.device.split(", ")).contains(e.device) || Math.abs(a.time - e.time) > 30 * 60_000L) continue;
            String d = a.details.length() > 40 ? a.details.substring(0, 40) : a.details;
            boolean who = !a.who.equals("-") && ((e.ip != null && e.ip.equals(a.who)) || (e.user != null && e.user.equalsIgnoreCase(a.who)));
            if ((!d.isBlank() && m.contains(d.toLowerCase(Locale.ROOT))) || (who && Math.abs(a.time - e.time) < 10 * 60_000L)) out.add(a);
        }
        return out;
    }

    /** Every stored alert (for the ATT&amp;CK coverage counts), regardless of filters. */
    public synchronized List<Alert> allAlerts() {
        return new ArrayList<>(alerts);
    }

    /** Number of logs stored. */
    public synchronized long totalEvents() {
        return events.size();
    }

    /** Number of alerts stored. */
    public synchronized long totalAlerts() {
        return alerts.size();
    }
}
