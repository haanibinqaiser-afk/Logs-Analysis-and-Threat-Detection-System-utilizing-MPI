package ltde;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Knowledge about log entries, for the log properties window: what an event ID means in plain words, the meaning of
 * Windows logon types, and splitting a log's text into its individual fields (name = value).
 */
final class EventInfo {
    private EventInfo() {}

    private static final Map<String, String> WINDOWS = new HashMap<>(), SYSMON = new HashMap<>(), PROGRAMS = new HashMap<>();

    static {
        String[][] w = {
                {"4624", "An account signed in successfully."}, {"4625", "A sign-in FAILED (wrong user name or password)."},
                {"4634", "An account signed out."}, {"4647", "A user started signing out."},
                {"4648", "A sign-in was attempted with explicitly given credentials (runas, or connecting with another account)."},
                {"4672", "Special (administrator-level) privileges were given to a new sign-in."},
                {"4688", "A new process (program) was started."}, {"4689", "A process ended."},
                {"4697", "A service was installed on the system."}, {"4698", "A scheduled task was created."},
                {"4699", "A scheduled task was deleted."}, {"4700", "A scheduled task was enabled."}, {"4702", "A scheduled task was changed."},
                {"4719", "The system audit policy was changed (what Windows records in its logs)."},
                {"4720", "A user account was created."}, {"4722", "A user account was enabled."}, {"4723", "A user tried to change their password."},
                {"4724", "Someone reset an account's password."}, {"4725", "A user account was disabled."}, {"4726", "A user account was deleted."},
                {"4728", "A member was added to a security-enabled global group."},
                {"4732", "A member was added to a security-enabled local group (for example Administrators)."},
                {"4738", "A user account was changed."}, {"4740", "A user account was locked out after too many wrong passwords."},
                {"4756", "A member was added to a security-enabled universal group."},
                {"4768", "A Kerberos authentication ticket (TGT) was requested (domain sign-in)."},
                {"4769", "A Kerberos service ticket was requested."}, {"4771", "Kerberos pre-authentication failed (wrong password)."},
                {"4776", "The computer tried to validate an account's credentials (NTLM)."},
                {"4798", "A user's local group membership was looked up."}, {"4799", "A local group's members were looked up."},
                {"4946", "A rule was added to the Windows Firewall exception list."}, {"4950", "A Windows Firewall setting was changed."},
                {"5156", "The Windows Filtering Platform allowed a network connection."},
                {"1102", "The Security audit log was CLEARED."}, {"104", "An event log was cleared."},
                {"7045", "A new service was installed."}, {"7036", "A service started or stopped."},
                {"7040", "A service's start type was changed."}, {"7034", "A service stopped unexpectedly (crashed)."},
                {"6005", "The Event Log service started (the computer was switched on)."}, {"6006", "The Event Log service stopped (clean shutdown)."},
                {"6008", "The previous shutdown was unexpected (power loss or crash)."}, {"41", "The system restarted without shutting down cleanly."},
                {"1074", "A user or program shut down or restarted the computer."},
                {"1116", "Microsoft Defender detected malware or unwanted software."},
                {"1117", "Microsoft Defender took action to protect the computer from malware."},
                {"5001", "Microsoft Defender real-time protection was switched OFF."},
                {"5007", "Microsoft Defender's configuration was changed (for example an exclusion added)."},
                {"5010", "Microsoft Defender scanning for spyware was disabled."}, {"5012", "Microsoft Defender scanning for viruses was disabled."},
                {"4103", "PowerShell ran a command (module logging)."}, {"4104", "PowerShell ran a script block (the script text is recorded)."},
                {"1149", "Remote Desktop: a user authenticated over the network."},
                {"21", "Remote Desktop: a session sign-in succeeded."}, {"24", "Remote Desktop: a session was disconnected."},
                {"25", "Remote Desktop: a session was reconnected."}, {"2003", "Windows Firewall: a profile setting changed."},
                {"2004", "Windows Firewall: a rule was added."}, {"2006", "Windows Firewall: a rule was deleted."},
                {"2033", "Windows Firewall: all rules were deleted."}, {"106", "A scheduled task was registered."},
                {"140", "A scheduled task was updated."}, {"141", "A scheduled task was deleted."},
                {"1000", "An application crashed."}, {"1001", "Windows Error Reporting recorded a problem."},
                {"11707", "A program was installed (Windows Installer)."}, {"11724", "A program was removed (Windows Installer)."}};
        for (String[] p : w) WINDOWS.put(p[0], p[1]);
        String[][] s = {
                {"1", "Sysmon: a process was created (with its full command line and parent process)."},
                {"2", "Sysmon: a file's creation time was changed (an attacker hiding a file's age)."},
                {"3", "Sysmon: a network connection was made."}, {"5", "Sysmon: a process ended."},
                {"6", "Sysmon: a driver was loaded."}, {"7", "Sysmon: a DLL (image) was loaded."},
                {"8", "Sysmon: a process created a thread in another process (code injection)."},
                {"10", "Sysmon: a process opened another process (for example reading LSASS memory)."},
                {"11", "Sysmon: a file was created."}, {"12", "Sysmon: a registry key was created or deleted."},
                {"13", "Sysmon: a registry value was set."}, {"15", "Sysmon: a file stream was created (often a downloaded file)."},
                {"22", "Sysmon: a DNS query was made."}, {"23", "Sysmon: a file was deleted."}, {"25", "Sysmon: a process was tampered with."}};
        for (String[] p : s) SYSMON.put(p[0], p[1]);
        String[][] prog = {
                {"sshd", "The SSH server (remote sign-in to Linux)."}, {"sudo", "sudo: a user ran a command as administrator (root)."},
                {"su", "su: a user switched to another account."}, {"cron", "cron: scheduled jobs."}, {"crond", "cron: scheduled jobs."},
                {"kernel", "The Linux kernel (hardware, drivers, firewall)."}, {"systemd", "systemd: services starting and stopping."},
                {"useradd", "A user account was created."}, {"userdel", "A user account was deleted."}, {"usermod", "A user account was changed."},
                {"passwd", "A password was changed."}, {"groupadd", "A group was created."}, {"login", "A console sign-in."},
                {"systemd-logind", "User sessions (sign-in / sign-out)."}, {"pam_unix", "Linux password checks (PAM)."},
                {"apache2", "The Apache web server."}, {"httpd", "The Apache web server."}, {"nginx", "The nginx web server."}};
        for (String[] p : prog) PROGRAMS.put(p[0], p[1]);
    }

    /** What this log entry is, in plain words ("" if unknown). */
    static String meaning(LogEvent e) {
        String id = e.eventId == null ? "" : e.eventId.trim();
        String src = (e.source + " " + (e.channel == null ? "" : e.channel)).toLowerCase(Locale.ROOT);
        if ("web".equals(e.format) && id.matches("\\d{3}")) return httpStatus(Integer.parseInt(id));
        if (src.contains("sysmon") && SYSMON.containsKey(id)) return SYSMON.get(id);
        if (WINDOWS.containsKey(id) && ("windows".equals(e.format) || src.contains("security") || src.contains("system")
                || src.contains("application") || src.contains("defender") || src.contains("powershell"))) return WINDOWS.get(id);
        String p = id.toLowerCase(Locale.ROOT).replaceAll("\\[.*", "");
        return PROGRAMS.getOrDefault(p, "");
    }

    /** Meaning of an HTTP status code. */
    static String httpStatus(int s) {
        if (s == 200) return "HTTP 200: the web server answered the request successfully.";
        if (s == 301 || s == 302) return "HTTP " + s + ": the request was redirected.";
        if (s == 304) return "HTTP 304: not modified (the browser's cached copy is still good).";
        if (s == 400) return "HTTP 400: bad request (malformed - often from scanners or attacks).";
        if (s == 401) return "HTTP 401: sign-in required / wrong credentials.";
        if (s == 403) return "HTTP 403: access forbidden.";
        if (s == 404) return "HTTP 404: page not found (many 404s from one address = someone scanning for weaknesses).";
        if (s == 405) return "HTTP 405: method not allowed.";
        if (s == 500) return "HTTP 500: the web application crashed handling this request (attacks can cause this).";
        if (s >= 500) return "HTTP " + s + ": server error.";
        if (s >= 400) return "HTTP " + s + ": the request was refused.";
        return "HTTP " + s + ".";
    }

    /** Windows logon type number to words (from event 4624 / 4625). */
    static String logonType(String t) {
        return switch (t.trim()) {
            case "2" -> "2 - at the keyboard (interactive)";
            case "3" -> "3 - over the network (shared folder, remote tool)";
            case "4" -> "4 - batch job (scheduled task)";
            case "5" -> "5 - service";
            case "7" -> "7 - unlocking the screen";
            case "8" -> "8 - network, password sent in clear text";
            case "9" -> "9 - new credentials (runas /netonly)";
            case "10" -> "10 - Remote Desktop";
            case "11" -> "11 - cached credentials (offline)";
            default -> t;
        };
    }

    /** Section headers in Windows' readable event text ("Subject:", "New Logon:" ...). */
    private static final String[] HEADERS = {"Subject", "New Logon", "Logon Information", "Account For Which Logon Failed",
            "Failure Information", "Process Information", "Network Information", "Detailed Authentication Information",
            "Account Whose Credentials Were Used", "Target Server", "Service Information", "Creator Subject", "Target Subject",
            "Member", "Group", "Attributes", "Task Information", "Additional Information", "Account Information",
            "Target Account", "Changed Attributes", "New Account", "Impersonation Level", "Privileges", "Audit Policy Change",
            "Policy Change"};
    /** Field names in Windows' readable event text and in Sysmon / Defender events. */
    private static final String[] LABELS = {"Security ID", "Account Name", "Account Domain", "Logon ID", "Logon Type",
            "Restricted Admin Mode", "Virtual Account", "Elevated Token", "Linked Logon ID", "Network Account Name",
            "Network Account Domain", "Logon GUID", "Workstation Name", "Source Network Address", "Source Port",
            "Logon Process", "Authentication Package", "Transited Services", "Package Name (NTLM only)", "Key Length",
            "Process ID", "Process Name", "New Process ID", "New Process Name", "Token Elevation Type", "Mandatory Label",
            "Creator Process ID", "Creator Process Name", "Process Command Line", "Failure Reason", "Status", "Sub Status",
            "Service Name", "Service File Name", "Service Type", "Service Start Type", "Service Account", "Task Name",
            "Task Content", "Group Name", "Group Domain", "Caller Computer Name", "Target Server Name", "Client Address",
            "Client Port", "Ticket Encryption Type", "Ticket Options", "Failure Code", "Pre-Authentication Type",
            "Account Expires", "Password Last Set", "User Principal Name", "SAM Account Name", "Display Name",
            "Home Directory", "Primary Group ID", "Old UAC Value", "New UAC Value", "User Account Control", "Category",
            "Subcategory", "Subcategory GUID", "Changes", "Name", "ID", "Severity", "Path", "Detection Origin",
            "Detection Type", "Detection Source", "User", "Action", "Error Code", "Error description", "Signature Version",
            "Engine Version", "Product Name", "Product Version", "Old Value", "New Value", "Feature Name", "Reason",
            "Image", "Hashes", "Company", "Product", "Description", "Hostname", "Protocol", "Initiated"};
    private static final java.util.regex.Pattern LABEL;

    static {
        List<String> all = new ArrayList<>(List.of(HEADERS));
        all.addAll(List.of(LABELS));
        all.sort((a, b) -> b.length() - a.length());               // longest first: "Account Name" before "Name"
        StringBuilder alt = new StringBuilder();
        for (String s : all) alt.append(alt.length() == 0 ? "" : "|").append(java.util.regex.Pattern.quote(s));
        // a known label, or a CamelCase name such as ProcessId / CommandLine / UtcTime (Sysmon), followed by ":"
        LABEL = java.util.regex.Pattern.compile("(?<![\\w\\\\/])(" + alt + "|[A-Z][a-z]+(?:[A-Z][a-z0-9]*)+):(?=\\s|$)");
    }

    /**
     * Splits a log's text into {name, value} fields. Handles LTDE's raw Windows format ("Event 4624: Name: value; ..."),
     * Windows' readable text (fields grouped under headers such as "New Logon:"; the header is put in front of the
     * field name) and Sysmon's "Name: value" pairs. The first entry ("Description") is the text before the first field.
     */
    static List<String[]> fields(String message) {
        List<String[]> out = new ArrayList<>();
        if (message == null || message.isBlank()) return out;
        String m = message.strip();
        if (m.matches("(?s)Event \\d+: .*;\\s*")) {                // raw format
            String body = m.substring(m.indexOf(": ") + 2).strip();
            if (body.endsWith(";")) body = body.substring(0, body.length() - 1);
            for (String part : body.split(";\\s+")) {
                int c = part.indexOf(": ");
                if (c > 0) out.add(new String[]{part.substring(0, c).strip(), value(part.substring(0, c), part.substring(c + 2))});
            }
            return out;
        }
        java.util.regex.Matcher x = LABEL.matcher(m);
        List<int[]> spots = new ArrayList<>();
        while (x.find()) spots.add(new int[]{x.start(), x.end()});
        if (spots.size() < 2) return out;                        // not a structured message
        String intro = m.substring(0, spots.get(0)[0]).strip();
        if (intro.endsWith(":")) intro = intro.substring(0, intro.length() - 1);
        if (!intro.isEmpty()) out.add(new String[]{"Description", intro});
        String section = "";
        for (int i = 0; i < spots.size(); i++) {
            String name = m.substring(spots.get(i)[0], spots.get(i)[1] - 1).strip();
            if (name.equals("Logon Type") && section.equals("Subject")) section = "";   // stands on its own in failed sign-ins
            String val = m.substring(spots.get(i)[1], i + 1 < spots.size() ? spots.get(i + 1)[0] : m.length()).strip();
            if (val.isEmpty() && List.of(HEADERS).contains(name)) {
                section = name;
                continue;
            }
            if (val.isEmpty()) continue;
            out.add(new String[]{section.isEmpty() ? name : section + " > " + name, value(name, val)});
        }
        return out;
    }

    /** Makes some values readable (logon types, Windows status codes). */
    private static String value(String name, String v) {
        String n = name.strip();
        if (n.equalsIgnoreCase("Logon Type") || n.equals("LogonType")) return logonType(v);
        if (n.equalsIgnoreCase("Status") || n.equalsIgnoreCase("Sub Status") || n.equals("SubStatus") || n.equalsIgnoreCase("Failure Code")) {
            String w = switch (v.toLowerCase(Locale.ROOT)) {
                case "0xc000006a" -> "wrong password";
                case "0xc0000064" -> "user name does not exist";
                case "0xc000006d" -> "bad user name or password";
                case "0xc0000234" -> "account locked out";
                case "0xc0000072" -> "account disabled";
                case "0xc000006f" -> "sign-in outside allowed hours";
                case "0xc0000070" -> "sign-in from a computer that is not allowed";
                case "0xc0000071", "0xc0000224" -> "password expired / must change";
                case "0xc0000193" -> "account expired";
                case "0x18" -> "wrong password (Kerberos)";
                default -> "";
            };
            return w.isEmpty() ? v : v + "  (" + w + ")";
        }
        return v;
    }
}
