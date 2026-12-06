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
 */
public class Store {
    /** True once the oldest logs had to be dropped because Java's memory was almost full (there is no fixed limit). */
    public volatile boolean droppedForMemory;

    /** One row of the Devices table. */
    public static class Device {
        public String name, ip = "-", os = "-", ranks = "-", role, status = "Online", sources = "-";
        public boolean selected = true;
        public long events, alerts, lastSeen;
    }

    private final Map<String, Device> devices = new LinkedHashMap<>();
    private final ArrayDeque<LogEvent> events = new ArrayDeque<>();
    private final ArrayDeque<Alert> alerts = new ArrayDeque<>();
    private final Map<String, Integer> failedLogins = new HashMap<>();       // attacker -> failed logins (all devices)
    private final Map<String, Set<String>> failedOn = new HashMap<>();       // attacker -> devices where it happened
    private final Set<String> bruteForceReported = new HashSet<>();

    /** Builds the device list from what every MPI rank reported at start-up. */
    public synchronized void setDevices(DeviceInfo[] ranks) {
        for (DeviceInfo d : ranks) {
            Device row = devices.computeIfAbsent(d.host, h -> new Device());
            row.name = d.host;
            row.ip = d.ip;
            row.os = d.os;
            row.ranks = row.ranks.equals("-") ? String.valueOf(d.rank) : row.ranks + ", " + d.rank;
            row.role = d.rank == Cluster.ROOT ? "SOC server + agent" : row.role == null ? "Agent" : row.role;
            if (d.collector && !d.admin && d.os.toLowerCase(Locale.ROOT).contains("win")) {
                row.status = "Online (not admin: no sign-in logs)";
            }
        }
    }

    /**
     * For loading the whole history: every rank on a SELECTED computer gets a part. Returns {slice, slices}:
     * rank r reads part slice[r] of slices[r] parts of its computer's logs (slices[r] = 0: not taking part).
     */
    public synchronized int[][] historySlices(DeviceInfo[] ranks) {
        int[] slice = new int[ranks.length], slices = new int[ranks.length];
        Map<String, List<Integer>> byHost = new LinkedHashMap<>();
        for (int r = 0; r < ranks.length; r++) byHost.computeIfAbsent(ranks[r].host, h -> new ArrayList<>()).add(r);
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

    /**
     * Adds the results of one MPI round. Also runs the cross-device rule: failed logins of the same
     * attacker are added up over ALL devices. Returns the alerts that are new in this round.
     */
    public synchronized List<Alert> add(Analyzer.Result[] results, String importedFile) {
        List<Alert> fresh = new ArrayList<>();
        long now = System.currentTimeMillis();
        if (importedFile != null) {
            Device d = devices.computeIfAbsent("Imported: " + importedFile, n -> new Device());
            d.name = "Imported: " + importedFile;
            d.role = "Imported file";
            d.status = "Imported";
            d.lastSeen = now;
        }
        // put this round's logs and alerts in time order (different sources arrive in any order)
        List<LogEvent> newEvents = new ArrayList<>();
        List<Alert> newAlerts = new ArrayList<>();
        for (Analyzer.Result r : results) {
            newEvents.addAll(r.events);
            newAlerts.addAll(r.alerts);
        }
        newEvents.sort(java.util.Comparator.comparingLong(e -> e.time));
        newAlerts.sort(java.util.Comparator.comparingLong(a -> a.time));
        for (LogEvent e : newEvents) {
            events.addLast(e);
            device(e.device).events++;
        }
        for (Alert a : newAlerts) {
            alerts.addLast(a);
            fresh.add(a);
            device(a.device).alerts++;
        }
        for (Analyzer.Result r : results) {
            if (importedFile == null && (r.computeMs > 0 || r.lines > 0)) {     // this device took part in the round
                Device d = devices.get(r.host);
                if (d != null) {
                    d.lastSeen = now;
                    if (!r.notes.isEmpty()) d.status = "Online - " + String.join("; ", r.notes);
                    if (!r.sources.isEmpty()) d.sources = String.join(", ", r.sources);
                }
            }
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
                Alert a = new Alert(now, String.join(", ", where), Threat.BRUTE_FORCE, who,
                        f.getValue() + " failed logins" + (where.size() > 1 ? " on " + where.size() + " devices" : ""));
                alerts.addLast(a);
                fresh.add(a);
                device(where.iterator().next()).alerts++;
            }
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

    /** The device row with that name; created if it does not exist yet (for example for an imported file). */
    private Device device(String name) {
        return devices.computeIfAbsent(name, n -> {
            Device d = new Device();
            d.name = n;
            d.role = "Imported file";
            d.status = "Imported";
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
        return alerts(minSeverity, search, null);
    }

    /** Alerts at or above a severity that match the search, newest first. onlyDevice = one device, or null for all ticked devices. */
    public synchronized List<Alert> alerts(Threat.Severity minSeverity, String search, String onlyDevice) {
        String q = search.toLowerCase(Locale.ROOT).trim();
        List<Alert> out = new ArrayList<>();
        for (Iterator<Alert> it = alerts.descendingIterator(); it.hasNext(); ) {
            Alert a = it.next();
            boolean shown = false;
            for (String dev : a.device.split(", ")) shown |= onlyDevice != null ? onlyDevice.equals(dev) : visible(dev);
            if (!shown || a.threat.severity.ordinal() < minSeverity.ordinal()) continue;
            if (!q.isEmpty() && !(a.details.toLowerCase(Locale.ROOT).contains(q) || a.who.toLowerCase(Locale.ROOT).contains(q)
                    || a.threat.title.toLowerCase(Locale.ROOT).contains(q))) continue;
            out.add(a);
        }
        return out;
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
