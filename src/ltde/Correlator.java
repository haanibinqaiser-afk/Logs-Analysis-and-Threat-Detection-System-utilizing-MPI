package ltde;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.TreeMap;

/**
 * Correlation rules (SOC server only): they look at SEVERAL events, possibly from different computers, inside a
 * time window. One event alone is harmless; the combination is an attack.
 * <ul>
 *   <li><b>Password guessing succeeded</b> ({@link Threat#ACCOUNT_COMPROMISE}): at least {@link #COMPROMISE_FAILS}
 *       failed logins and then a successful login from the same address (or user) within 10 minutes.</li>
 *   <li><b>Password spraying</b> ({@link Threat#PASSWORD_SPRAY}): one address fails on at least {@link #SPRAY_USERS}
 *       different accounts within 10 minutes.</li>
 *   <li><b>Lateral movement</b> ({@link Threat#LATERAL_MOVEMENT}): one account logs in remotely to at least
 *       {@link #LATERAL_DEVICES} different computers within 15 minutes.</li>
 *   <li><b>Attack chain</b> ({@link Threat#ATTACK_CHAIN}): on one computer a protection is switched off (antivirus,
 *       firewall, log cleared, audit policy) and within 30 minutes something persistent is installed or a suspicious
 *       script runs.</li>
 * </ul>
 * The history is loaded newest-first, so events do NOT arrive in time order. Every rule therefore keeps the relevant
 * events sorted by time (TreeMap) and looks at the window around each new event, in both directions.
 * Each finding is reported once per key and window. Only the GUI thread calls this class (through the Store).
 */
final class Correlator {
    static final int COMPROMISE_FAILS = 5, SPRAY_USERS = 5, LATERAL_DEVICES = 3;
    static final long MIN = 60_000L;
    static final long COMPROMISE_WINDOW = 10 * MIN, SPRAY_WINDOW = 10 * MIN, LATERAL_WINDOW = 15 * MIN, CHAIN_WINDOW = 30 * MIN;

    /** Per key (address or user@device): failed-login times, and successful-login times. */
    private final Map<String, TreeMap<Long, Integer>> fails = new HashMap<>();
    private final Map<String, TreeMap<Long, String>> successes = new HashMap<>();
    /** Per address: time -> account it failed on. */
    private final Map<String, TreeMap<Long, List<String>>> failedUsers = new HashMap<>();
    /** Per account: time -> device it logged in to remotely. */
    private final Map<String, TreeMap<Long, List<String>>> remoteLogins = new HashMap<>();
    /** Per device: times protections were switched off, and times persistence/execution was seen (with a description). */
    private final Map<String, TreeMap<Long, String>> evasion = new HashMap<>(), persistence = new HashMap<>();
    private final Set<String> reported = new HashSet<>();

    /** Feeds one round's new events and alerts in; returns the correlation alerts found. */
    List<Alert> process(List<LogEvent> events, List<Alert> alerts) {
        List<Alert> out = new ArrayList<>();
        for (LogEvent e : events) {
            if (e.tag == null) continue;
            String key = e.ip != null ? e.ip : (e.user == null ? "unknown" : e.user) + " on " + e.device;
            if (e.tag.equals("auth_fail")) {
                fails.computeIfAbsent(key, k -> new TreeMap<>()).merge(e.time, 1, Integer::sum);
                checkCompromiseAroundFail(key, e.time, out);
                if (e.ip != null && e.user != null) {
                    failedUsers.computeIfAbsent(e.ip, k -> new TreeMap<>()).computeIfAbsent(e.time, k -> new ArrayList<>()).add(e.user.toLowerCase());
                    checkSpray(e.ip, e.time, out);
                }
            } else {                                               // auth_ok or auth_ok_remote
                successes.computeIfAbsent(key, k -> new TreeMap<>()).put(e.time, e.device + "|" + (e.user == null ? "?" : e.user));
                checkCompromise(key, e.time, out);
                if (e.tag.equals("auth_ok_remote") && e.user != null) {
                    String account = e.user.toLowerCase();
                    remoteLogins.computeIfAbsent(account, k -> new TreeMap<>()).computeIfAbsent(e.time, k -> new ArrayList<>()).add(e.device);
                    checkLateral(account, e.user, e.time, out);
                }
            }
        }
        for (Alert a : alerts) {
            String kind = chainRole(a);
            if (kind == null) continue;
            for (String device : a.device.split(", ")) {
                (kind.equals("evasion") ? evasion : persistence).computeIfAbsent(device, k -> new TreeMap<>()).put(a.time, a.title);
                checkChain(device, a.time, out);
            }
        }
        return out;
    }

    /** "evasion" for alerts that switch a protection off, "persistence" for things installed or run afterwards, else null. */
    private static String chainRole(Alert a) {
        if (a.threat == Threat.ATTACK_CHAIN) return null;
        if (a.threat == Threat.ANTIVIRUS_OFF || a.threat == Threat.FIREWALL_OFF || a.threat == Threat.LOG_CLEARED
                || "T1562.002".equals(a.technique) || "T1562.001".equals(a.technique)) return "evasion";
        if (a.threat == Threat.NEW_SERVICE || a.threat == Threat.NEW_SCHEDULED_TASK || a.threat == Threat.NEW_USER
                || a.threat == Threat.ADMIN_ADDED || a.threat == Threat.SUSPICIOUS_POWERSHELL || a.threat == Threat.MALWARE
                || "Persistence".equals(a.tactic) || "Execution".equals(a.tactic)) return "persistence";
        return null;
    }

    /** A success at time t: were there enough failures in the 10 minutes before it? */
    private void checkCompromise(String key, long t, List<Alert> out) {
        TreeMap<Long, Integer> f = fails.get(key);
        if (f == null) return;
        int n = sum(f.subMap(t - COMPROMISE_WINDOW, true, t, true));
        if (n >= COMPROMISE_FAILS) {
            String[] dev = successes.get(key).get(t).split("\\|", 2);
            report(out, "compromise|" + key + "|" + t / COMPROMISE_WINDOW, new Alert(t, dev[0], Threat.ACCOUNT_COMPROMISE, key,
                    n + " failed logins and then a successful login as '" + dev[1] + "' within 10 minutes"));
        }
    }

    /** A new failure at time t can complete the pattern for a success that arrived earlier (history is out of order). */
    private void checkCompromiseAroundFail(String key, long t, List<Alert> out) {
        TreeMap<Long, String> s = successes.get(key);
        if (s == null) return;
        for (Long success : s.subMap(t, true, t + COMPROMISE_WINDOW, true).keySet()) checkCompromise(key, success, out);
    }

    /** One address failing on many different accounts within 10 minutes. */
    private void checkSpray(String ip, long t, List<Alert> out) {
        NavigableMap<Long, List<String>> w = failedUsers.get(ip).subMap(t - SPRAY_WINDOW, true, t + SPRAY_WINDOW, true);
        // find a 10-minute window containing t with enough different users
        for (Long start : w.subMap(t - SPRAY_WINDOW, true, t, true).keySet()) {
            Set<String> users = new HashSet<>();
            for (List<String> u : w.subMap(start, true, start + SPRAY_WINDOW, true).values()) users.addAll(u);
            if (users.size() >= SPRAY_USERS) {
                report(out, "spray|" + ip + "|" + start / SPRAY_WINDOW, new Alert(start, "", Threat.PASSWORD_SPRAY, ip,
                        "Failed logins on " + users.size() + " different accounts within 10 minutes: " + preview(users)));
                return;
            }
        }
    }

    /** One account logging in remotely to many different computers within 15 minutes. */
    private void checkLateral(String account, String user, long t, List<Alert> out) {
        NavigableMap<Long, List<String>> all = remoteLogins.get(account);
        for (Long start : all.subMap(t - LATERAL_WINDOW, true, t, true).keySet()) {
            Set<String> devices = new java.util.LinkedHashSet<>();
            for (List<String> d : all.subMap(start, true, start + LATERAL_WINDOW, true).values()) devices.addAll(d);
            if (devices.size() >= LATERAL_DEVICES) {
                report(out, "lateral|" + account + "|" + start / LATERAL_WINDOW, new Alert(start, String.join(", ", devices),
                        Threat.LATERAL_MOVEMENT, user, "Remote logins to " + devices.size() + " computers within 15 minutes: " + preview(devices)));
                return;
            }
        }
    }

    /** On one device: a protection switched off, then persistence / execution within 30 minutes. */
    private void checkChain(String device, long t, List<Alert> out) {
        TreeMap<Long, String> off = evasion.get(device), after = persistence.get(device);
        if (off == null || after == null) return;
        for (Map.Entry<Long, String> o : off.subMap(t - CHAIN_WINDOW, true, t, true).entrySet()) {
            Map.Entry<Long, String> p = after.ceilingEntry(o.getKey());
            if (p != null && p.getKey() - o.getKey() <= CHAIN_WINDOW) {
                report(out, "chain|" + device + "|" + o.getKey() / CHAIN_WINDOW, new Alert(p.getKey(), device, Threat.ATTACK_CHAIN, "-",
                        "'" + o.getValue() + "' at " + SocWindow.time(o.getKey()) + ", then '" + p.getValue() + "' at " + SocWindow.time(p.getKey())));
                return;
            }
        }
        // the new alert may be the persistence part: look back for a protection switched off before it
        Map.Entry<Long, String> o = off.floorEntry(t);
        if (o != null && t - o.getKey() <= CHAIN_WINDOW && after.containsKey(t)) {
            report(out, "chain|" + device + "|" + o.getKey() / CHAIN_WINDOW, new Alert(t, device, Threat.ATTACK_CHAIN, "-",
                    "'" + o.getValue() + "' at " + SocWindow.time(o.getKey()) + ", then '" + after.get(t) + "' at " + SocWindow.time(t)));
        }
    }

    private void report(List<Alert> out, String key, Alert a) {
        if (reported.add(key)) out.add(a);
    }

    private static int sum(Map<Long, Integer> m) {
        int n = 0;
        for (int v : m.values()) n += v;
        return n;
    }

    private static String preview(Set<String> items) {
        List<String> l = new ArrayList<>(items);
        return l.size() <= 6 ? String.join(", ", l) : String.join(", ", l.subList(0, 6)) + " ...";
    }
}
