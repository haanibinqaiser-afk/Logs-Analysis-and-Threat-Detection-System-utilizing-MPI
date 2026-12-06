package ltde;

import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The threat rules. Two kinds:
 * <ul>
 *   <li><b>Single-event rules</b> ({@link #check}): one log line is enough, e.g. Defender event 1116 = malware,
 *       or "UNION SELECT" in a web request = SQL injection.</li>
 *   <li><b>Counting rules</b>: password guessing needs many lines, so threads only count failed logins
 *       ({@link #isFailedLogin}) and the SOC server decides once the counts are merged.</li>
 * </ul>
 * The compiled patterns never change, so all threads can share them safely.
 */
public final class Detector {
    private Detector() {}

    /** Failed logins from one attacker before it counts as a password-guessing attack. */
    public static final int BRUTE_FORCE_LIMIT = 10;

    private static final Pattern SQL = Pattern.compile(
            "union(\\s|\\+)+(all(\\s|\\+)+)?select|'\\s*or\\s*'?\\d*'?\\s*=\\s*'?\\d*|\\bor\\s+1\\s*=\\s*1|sleep\\s*\\(\\s*\\d|information_schema|;\\s*drop\\s+table|'\\s*--");
    private static final Pattern XSS = Pattern.compile("<\\s*script|javascript\\s*:|\\bon(error|load)\\s*=|document\\.cookie");
    private static final Pattern TRAVERSAL = Pattern.compile("\\.\\./|\\.\\.\\\\|/etc/(passwd|shadow)|win\\.ini");
    private static final Pattern COMMAND = Pattern.compile("(;|\\||&&|`|\\$\\()\\s*(cat|ls|id|whoami|wget|curl|bash|sh|nc|powershell)\\b(?!\\s*=)");
    private static final Pattern EVIL_POWERSHELL = Pattern.compile(
            "invoke-mimikatz|amsiutils|disablerealtimemonitoring|downloadstring\\s*\\(|downloadfile\\s*\\("
                    + "|frombase64string[\\s\\S]{0,300}\\b(iex|invoke-expression)\\b|\\b(iex|invoke-expression)\\b[\\s\\S]{0,300}frombase64string");
    private static final String[] TOOLS = {"sqlmap", "nikto", "nmap", "masscan", "gobuster", "dirbuster", "wpscan", "hydra"};

    /** Adds an alert to {@code out} for every single-event rule that matches. */
    public static void check(LogEvent e, List<Alert> out) {
        if ("windows".equals(e.format)) {
            windowsRules(e, out);
        } else if (!"syslog".equals(e.format)) {
            webRules(e, out);
        }
    }

    /** Rules for Windows events: decided by the log (source) and the event ID, for example Defender event 1116 = malware. */
    private static void windowsRules(LogEvent e, List<Alert> out) {
        String id = e.eventId;
        String m = e.message.toLowerCase(Locale.ROOT);
        switch (e.source) {
            case "Defender" -> {
                if (id.equals("1116") || id.equals("1117") || id.equals("1006") || id.equals("1015")) add(out, e, Threat.MALWARE);
                if (id.equals("5001") || id.equals("5010") || id.equals("5012")) add(out, e, Threat.ANTIVIRUS_OFF);
            }
            case "Security" -> {
                if (id.equals("1102")) add(out, e, Threat.LOG_CLEARED);
                if (id.equals("4720")) add(out, e, Threat.NEW_USER);
                if ((id.equals("4732") || id.equals("4728") || id.equals("4756")) && m.contains("admin")) add(out, e, Threat.ADMIN_ADDED);
                if (id.equals("4740")) add(out, e, Threat.ACCOUNT_LOCKOUT);
                if (id.equals("4697")) add(out, e, Threat.NEW_SERVICE);
            }
            case "System" -> {
                if (id.equals("104")) add(out, e, Threat.LOG_CLEARED);
                if (id.equals("7045")) add(out, e, Threat.NEW_SERVICE);
            }
            case "PowerShell" -> {
                if (id.equals("4104") && EVIL_POWERSHELL.matcher(m).find()) add(out, e, Threat.SUSPICIOUS_POWERSHELL);
            }
            case "Task Scheduler" -> {
                if (id.equals("106")) add(out, e, Threat.NEW_SCHEDULED_TASK);       // task registered
            }
            case "Firewall" -> {
                // routine rule changes by installed programs (2097, 2052 ...) are only shown as logs, not alerts
                if (id.equals("2003") && (m.contains("value: no") || m.contains("value:no"))) add(out, e, Threat.FIREWALL_OFF);
                if (id.equals("2033")) add(out, e, Threat.FIREWALL_OFF);            // all rules deleted
            }
            case "Remote Desktop" -> {
                if (id.equals("1149")) add(out, e, Threat.REMOTE_LOGIN);            // RDP authentication succeeded
            }
            default -> { }
        }
    }

    /** Rules for web, application and text lines: URL-decode the message, then look for attack patterns and hacking-tool names. */
    private static void webRules(LogEvent e, List<Alert> out) {
        String m = decode(e.message).toLowerCase(Locale.ROOT);
        if (SQL.matcher(m).find()) add(out, e, Threat.SQL_INJECTION);
        if (XSS.matcher(m).find()) add(out, e, Threat.XSS);
        if (TRAVERSAL.matcher(m).find()) add(out, e, Threat.PATH_TRAVERSAL);
        if (COMMAND.matcher(m).find()) add(out, e, Threat.COMMAND_INJECTION);
        for (String tool : TOOLS) {
            if (m.contains(tool)) {
                add(out, e, Threat.HACKING_TOOL);
                break;
            }
        }
    }

    /** Creates an alert for this event (who = its IP address, otherwise its user) and adds it to the list. */
    private static void add(List<Alert> out, LogEvent e, Threat t) {
        out.add(new Alert(e.time, e.device, t, e.ip != null ? e.ip : e.user, e.message));
    }

    /** Is this line a failed login? (Windows 4625, Linux "Failed password", JSON login_failed.) */
    public static boolean isFailedLogin(LogEvent e) {
        if ("windows".equals(e.format)) return e.source.equals("Security") && e.eventId.equals("4625");
        if ("syslog".equals(e.format)) return e.message.startsWith("Failed password") || e.message.contains("authentication failure");
        return "login_failed".equals(e.eventId);
    }

    /** Who is guessing passwords: the remote address if known, otherwise the user on that device. */
    public static String attacker(LogEvent e) {
        if (e.ip != null) return e.ip;
        return (e.user == null ? "unknown user" : e.user) + " on " + e.device;
    }

    /** URL-decodes twice (attackers double-encode, e.g. %252e%252e%252f = ../). */
    static String decode(String s) {
        for (int pass = 0; pass < 2 && s.indexOf('%') >= 0; pass++) {
            StringBuilder sb = new StringBuilder(s.length());
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c == '%' && i + 2 < s.length() && Character.digit(s.charAt(i + 1), 16) >= 0 && Character.digit(s.charAt(i + 2), 16) >= 0) {
                    sb.append((char) Integer.parseInt(s.substring(i + 1, i + 3), 16));
                    i += 2;
                } else {
                    sb.append(c == '+' ? ' ' : c);
                }
            }
            s = sb.toString();
        }
        return s;
    }
}
