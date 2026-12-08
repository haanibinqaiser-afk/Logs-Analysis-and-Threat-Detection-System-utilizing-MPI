package ltde;

import java.time.Instant;
import java.time.Year;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.temporal.ChronoField;
import java.util.Locale;

/**
 * Turns one raw log line into a {@link LogEvent}.
 * The format is recognised from the first characters of the line:
 * <pre>
 *   &lt;Event ...            Windows event log (exported with wevtutil)
 *   { ... }               JSON line (also the format of our own export)
 *   Dec 10 06:55:46 ...   Linux syslog / auth.log
 *   1.2.3.4 - - [..] "GET  web server access log (Apache / Nginx)
 *   anything else         plain text
 * </pre>
 * All methods are static and use no shared variables, so many threads can call them at once.
 */
public final class Parser {
    private Parser() {}

    private static final DateTimeFormatter WEB_TIME = DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss Z", Locale.ENGLISH);
    private static final DateTimeFormatter SYSLOG_TIME = new DateTimeFormatterBuilder().appendPattern("MMM d HH:mm:ss")
            .parseDefaulting(ChronoField.YEAR, Year.now().getValue()).toFormatter(Locale.ENGLISH);
    private static final String MONTHS = "JanFebMarAprMayJunJulAugSepOctNovDec";

    /** Main entry point: looks at the first characters to recognise the format and calls the matching method. Returns null for an empty line; lines in an unknown format become plain text. */
    public static LogEvent parse(String line, String device, String source) {
        if (line == null) return null;
        line = line.strip();
        if (line.isEmpty()) return null;
        try {
            if (line.startsWith("<Event")) return windows(line, device);
            if (line.charAt(0) == '{') return json(line, device, source);
            if (line.length() > 15 && MONTHS.contains(line.substring(0, 3)) && line.charAt(3) == ' ') return syslog(line, device, source);
            if (line.length() > 20 && line.charAt(4) == '-' && line.charAt(10) == 'T' && Character.isDigit(line.charAt(0))) return isoSyslog(line, device, source);
            if (Character.isDigit(line.charAt(0)) && line.contains(" [") && line.contains("\"")) return web(line, device, source);
        } catch (RuntimeException badLine) {
            // fall through: a line we cannot understand is still kept as plain text
        }
        return text(line, device, source);
    }

    // ------------------------------------------------------------------ Windows event (XML)
    private static LogEvent windows(String x, String device) {
        LogEvent e = new LogEvent();
        e.format = "windows";
        e.device = device;
        e.eventId = text(x, "EventID");
        String channel = text(x, "Channel");
        e.channel = channel;
        e.source = channel == null ? "Windows" : channel.contains("Windows Defender") ? "Defender"
                : channel.contains("Sysmon") ? "Sysmon"
                : channel.contains("PowerShell") ? "PowerShell" : channel.contains("TaskScheduler") ? "Task Scheduler"
                : channel.contains("Firewall") ? "Firewall" : channel.contains("TerminalServices") ? "Remote Desktop" : channel;
        String record = text(x, "EventRecordID");
        if (record != null && !record.isEmpty() && record.chars().allMatch(Character::isDigit)) e.recordId = Long.parseLong(record);
        e.time = isoTime(attribute(x, "SystemTime"));
        String level = text(x, "Level");
        e.level = "1".equals(level) ? LogEvent.Level.CRITICAL : "2".equals(level) ? LogEvent.Level.ERROR
                : "3".equals(level) ? LogEvent.Level.WARNING : LogEvent.Level.INFO;
        String ip = data(x, "IpAddress");
        if (ip != null && !ip.equals("-") && !ip.equals("127.0.0.1") && !ip.equals("::1")) e.ip = ip.replace("::ffff:", "");
        e.user = data(x, "TargetUserName");
        if ("Remote Desktop".equals(e.source)) {           // RDP events keep user and address in Param1 / Param3
            e.user = text(x, "Param1");
            String rdpIp = text(x, "Param3");
            if (rdpIp != null && !rdpIp.isBlank()) e.ip = rdpIp;
        }
        if ("Sysmon".equals(e.source)) {                    // Sysmon: who ran it, and the address for network events
            String u = data(x, "User");
            if (u != null && !u.isBlank()) e.user = u;
            String dst = data(x, "DestinationIp");
            if (dst != null && !dst.isBlank()) e.ip = dst;
        }
        String msg = text(x, "Message");                    // the readable text Windows shows in Event Viewer
        if (msg == null || msg.isBlank()) {                 // raw format (older history): build a text from the event's fields
            e.raw = x.indexOf("<RenderingInfo") < 0;
            msg = "Event " + e.eventId + ": " + dataPairs(x);
        }
        e.message = msg.replaceAll("\\s+", " ").trim();
        tagWindowsLogin(e, x);
        return e;
    }

    /** Marks logins for the correlation rules: failed (4625), successful (4624) and remote (network / RDP) logins. */
    private static void tagWindowsLogin(LogEvent e, String x) {
        if ("Security".equals(e.source) && "4625".equals(e.eventId)) {
            e.tag = "auth_fail";
        } else if ("Security".equals(e.source) && "4624".equals(e.eventId)) {
            String type = data(x, "LogonType");
            boolean person = e.user != null && !e.user.endsWith("$") && !e.user.equalsIgnoreCase("ANONYMOUS LOGON")
                    && !e.user.equalsIgnoreCase("SYSTEM") && !e.user.startsWith("DWM-") && !e.user.startsWith("UMFD-");
            if (!person) return;
            e.tag = e.ip != null && ("3".equals(type) || "10".equals(type)) ? "auth_ok_remote" : "auth_ok";
        } else if ("Remote Desktop".equals(e.source) && "1149".equals(e.eventId)) {
            e.tag = "auth_ok_remote";
        }
    }

    /** "Name: value; Name: value" of all EventData fields (used when Windows' readable message was not loaded). */
    private static String dataPairs(String x) {
        StringBuilder sb = new StringBuilder();
        int i = 0;
        while ((i = x.indexOf("<Data Name='", i)) >= 0) {
            int nameEnd = x.indexOf('\'', i + 12), gt = x.indexOf('>', nameEnd);
            if (nameEnd < 0 || gt < 0) break;
            String name = x.substring(i + 12, nameEnd);
            if (x.charAt(gt - 1) == '/') { i = gt; continue; }
            int end = x.indexOf("</Data>", gt);
            if (end < 0) break;
            String v = unescape(x.substring(gt + 1, end)).trim();
            if (!v.isEmpty() && !v.equals("-")) sb.append(name).append(": ").append(v).append("; ");
            i = end;
        }
        if (sb.length() == 0) return allData(x);
        return sb.substring(0, sb.length() - 2);
    }

    // ------------------------------------------------------------------ JSON line
    private static LogEvent json(String s, String device, String source) {
        LogEvent e = new LogEvent();
        e.format = or(jsonField(s, "format"), "json");     // our own export remembers the original format
        String dev = jsonField(s, "device");
        e.device = dev != null ? dev + " (imported)" : device;
        e.source = or(jsonField(s, "source"), source);
        String t = or(jsonField(s, "time"), jsonField(s, "ts"));
        e.time = t == null ? System.currentTimeMillis() : t.chars().allMatch(Character::isDigit) ? Long.parseLong(t) : isoTime(t);
        String level = jsonField(s, "level");
        e.level = levelOf(level);
        e.eventId = or(jsonField(s, "event"), "");
        if (e.eventId.equals("login_failed")) e.tag = "auth_fail";
        else if (e.eventId.equals("login_success") || e.eventId.equals("login_ok")) e.tag = "auth_ok_remote";
        e.ip = jsonField(s, "ip");
        e.user = jsonField(s, "user");
        e.message = or(or(jsonField(s, "msg"), jsonField(s, "message")), s);
        String path = jsonField(s, "path");
        if (path != null) e.message = path + " " + e.message;
        return e;
    }

    // ------------------------------------------------------------------ Linux syslog
    private static LogEvent syslog(String s, String device, String source) {
        String[] p = s.split("\\s+", 5);                  // month, day, time, host, rest
        LogEvent e = new LogEvent();
        e.format = "syslog";
        e.device = device;
        e.source = source;
        e.time = ZonedDateTime.of(java.time.LocalDateTime.parse(p[0] + " " + p[1] + " " + p[2], SYSLOG_TIME),
                java.time.ZoneId.systemDefault()).toInstant().toEpochMilli();
        return syslogBody(e, p.length > 4 ? p[4] : "");
    }

    /**
     * Newer Linux systems (Ubuntu 24.04, journalctl -o short-iso) write the time as ISO 8601:
     * 2026-12-08T10:15:02.123456+00:00 web01 sshd[812]: Failed password for root from 203.0.113.9 port 4022 ssh2
     */
    private static LogEvent isoSyslog(String s, String device, String source) {
        String[] p = s.split("\\s+", 3);                  // time, host, rest
        LogEvent e = new LogEvent();
        e.format = "syslog";
        e.device = device;
        e.source = source;
        String t = p[0];
        if (t.matches(".*[+-]\\d{4}$")) t = t.substring(0, t.length() - 2) + ":" + t.substring(t.length() - 2);   // +0000 -> +00:00
        e.time = java.time.OffsetDateTime.parse(t).toInstant().toEpochMilli();
        return syslogBody(e, p.length > 2 ? p[2] : "");
    }

    /** The part after the time and host: "program[pid]: message" - fills program, message, address, user, level and login tag. */
    private static LogEvent syslogBody(LogEvent e, String rest) {
        int colon = rest.indexOf(": ");
        String program = colon > 0 ? rest.substring(0, colon) : "";
        e.eventId = program.replaceAll("\\[.*", "");      // "sshd[24200]" -> "sshd"
        e.message = colon > 0 ? rest.substring(colon + 2) : rest;
        e.ip = wordAfter(e.message, " from ");
        if (e.ip == null) e.ip = wordAfter(e.message, "rhost=");
        e.user = wordAfter(e.message, "invalid user ");
        if (e.user == null) e.user = wordAfter(e.message, " for ");
        String m = e.message.toLowerCase(Locale.ROOT);
        if (m.contains("fail") || m.contains("invalid") || m.contains("refused") || m.contains("break-in")) e.level = LogEvent.Level.WARNING;
        if (m.contains("error")) e.level = LogEvent.Level.ERROR;
        if (e.message.startsWith("Failed password") || m.contains("authentication failure")) e.tag = "auth_fail";
        else if (e.message.startsWith("Accepted ")) e.tag = "auth_ok_remote";      // sshd: Accepted password/publickey for bob from ...
        return e;
    }

    // ------------------------------------------------------------------ web server access log
    private static LogEvent web(String s, String device, String source) {
        // 203.0.113.9 - alice [10/Oct/2026:13:55:36 +0000] "GET /index.php?id=1 HTTP/1.1" 200 2326 "-" "Mozilla/5.0"
        LogEvent e = new LogEvent();
        e.format = "web";
        e.device = device;
        e.source = source;
        e.ip = s.substring(0, s.indexOf(' '));
        int lb = s.indexOf('['), rb = s.indexOf(']', lb);
        e.time = ZonedDateTime.parse(s.substring(lb + 1, rb), WEB_TIME).toInstant().toEpochMilli();
        int q1 = s.indexOf('"', rb), q2 = s.indexOf('"', q1 + 1);
        String request = s.substring(q1 + 1, q2);
        String[] after = s.substring(q2 + 1).trim().split("\\s+");
        e.eventId = after.length > 0 ? after[0] : "";      // HTTP status code
        int status = e.eventId.matches("\\d{3}") ? Integer.parseInt(e.eventId) : 0;
        e.level = status >= 500 ? LogEvent.Level.ERROR : status >= 400 ? LogEvent.Level.WARNING : LogEvent.Level.INFO;
        int last = s.lastIndexOf('"'), prev = last > q2 ? s.lastIndexOf('"', last - 1) : -1;
        String agent = prev > q2 ? s.substring(prev + 1, last) : "";
        e.message = request + "  ->  " + e.eventId + (agent.isEmpty() || agent.equals("-") ? "" : "   [" + agent + "]");
        return e;
    }

    /** Any other line: kept as plain text; the level is guessed from words such as error, warn or critical. */
    private static LogEvent text(String s, String device, String source) {
        LogEvent e = new LogEvent();
        e.format = "text";
        e.device = device;
        e.source = source;
        e.time = System.currentTimeMillis();
        e.message = s;
        String m = s.toLowerCase(Locale.ROOT);
        e.level = m.contains("critical") || m.contains("fatal") ? LogEvent.Level.CRITICAL
                : m.contains("error") ? LogEvent.Level.ERROR : m.contains("warn") || m.contains("fail") ? LogEvent.Level.WARNING : LogEvent.Level.INFO;
        return e;
    }

    // ------------------------------------------------------------------ small helpers
    static LogEvent.Level levelOf(String s) {
        if (s == null) return LogEvent.Level.INFO;
        String u = s.toUpperCase(Locale.ROOT);
        if (u.startsWith("CRIT") || u.startsWith("FATAL")) return LogEvent.Level.CRITICAL;
        if (u.startsWith("ERR")) return LogEvent.Level.ERROR;
        if (u.startsWith("WARN")) return LogEvent.Level.WARNING;
        return LogEvent.Level.INFO;
    }

    /** Parses an ISO time such as 2026-12-01T07:29:00.777Z (the current time if it cannot be read). */
    private static long isoTime(String s) {
        try {
            return Instant.parse(s).toEpochMilli();
        } catch (Exception e) {
            return System.currentTimeMillis();
        }
    }

    /** Returns a, or b when a is null or empty. */
    private static String or(String a, String b) {
        return a != null && !a.isEmpty() ? a : b;
    }

    /** The word right after {@code marker}, or null. */
    private static String wordAfter(String s, String marker) {
        int i = s.indexOf(marker);
        if (i < 0) return null;
        int st = i + marker.length(), end = st;
        while (end < s.length() && !Character.isWhitespace(s.charAt(end)) && s.charAt(end) != ';') end++;
        return end > st ? s.substring(st, end) : null;
    }

    /** Text of {@code <tag ...>text</tag>}. */
    private static String text(String x, String tag) {
        int i = x.indexOf("<" + tag + ">");
        if (i < 0) i = x.indexOf("<" + tag + " ");
        if (i < 0) return null;
        int gt = x.indexOf('>', i);
        if (x.charAt(gt - 1) == '/') return null;          // empty element <Tag/>
        int end = x.indexOf("</" + tag + ">", gt);
        return end < 0 ? null : unescape(x.substring(gt + 1, end));
    }

    /** Value of an XML attribute written as name='value'. */
    private static String attribute(String x, String name) {
        int i = x.indexOf(name + "='");
        if (i < 0) return null;
        int st = i + name.length() + 2;
        return x.substring(st, x.indexOf('\'', st));
    }

    /** Value of a Windows event field written as {@code <Data Name='name'>value</Data>}. */
    private static String data(String x, String name) {
        String key = "<Data Name='" + name + "'>";
        int i = x.indexOf(key);
        if (i < 0) return null;
        int st = i + key.length();
        return unescape(x.substring(st, x.indexOf("</Data>", st)));
    }

    /** All Data values of an event joined together (used when Windows gives no readable message). */
    private static String allData(String x) {
        StringBuilder sb = new StringBuilder();
        int i = 0;
        while ((i = x.indexOf("<Data", i)) >= 0) {
            int gt = x.indexOf('>', i), end = x.indexOf("</Data>", gt);
            if (gt < 0 || end < 0 || x.charAt(gt - 1) == '/') { i = gt < 0 ? x.length() : gt; continue; }
            sb.append(unescape(x.substring(gt + 1, end))).append(' ');
            i = end;
        }
        return sb.toString().trim();
    }

    /** Turns XML escape codes (for example &amp;lt; and line-break codes) back into normal characters. */
    private static String unescape(String s) {
        if (s.indexOf('&') < 0) return s;
        s = s.replace("&#13;", "").replace("&#10;", " ").replace("&#9;", " ");   // line breaks inside Windows messages
        return s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&");
    }

    /** Value of "key":"value" (or "key":123) in a flat JSON line. */
    static String jsonField(String s, String key) {
        int i = s.indexOf("\"" + key + "\"");
        if (i < 0) return null;
        int c = s.indexOf(':', i + key.length() + 2);
        if (c < 0) return null;
        int p = c + 1;
        while (p < s.length() && s.charAt(p) == ' ') p++;
        if (p >= s.length()) return null;
        if (s.charAt(p) == '"') {
            StringBuilder sb = new StringBuilder();
            for (int k = p + 1; k < s.length(); k++) {
                char ch = s.charAt(k);
                if (ch == '\\' && k + 1 < s.length()) {
                    char n = s.charAt(++k);
                    sb.append(n == 'n' ? '\n' : n == 't' ? '\t' : n);
                } else if (ch == '"') {
                    return sb.toString();
                } else {
                    sb.append(ch);
                }
            }
            return sb.toString();
        }
        int end = p;
        while (end < s.length() && s.charAt(end) != ',' && s.charAt(end) != '}') end++;
        return s.substring(p, end).trim();
    }
}
