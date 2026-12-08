package ltde;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * Response actions, carried out ON THE AGENT computer when an analyst confirms them on the SOC's Alerts tab
 * (sent as an MPI RESPOND order to that computer's process):
 * <ul>
 *   <li><b>block_ip / unblock_ip</b>: Windows Firewall rules "LTDE block &lt;address&gt;" (in and out); iptables on Linux.</li>
 *   <li><b>disable_account / enable_account</b>: "net user NAME /active:no"; "usermod --lock" on Linux.</li>
 *   <li><b>isolate / release</b>: the firewall blocks all traffic except to and from the SOC server, so the PC can still
 *       be watched and released. Before isolating, the computer's own firewall settings (on/off and the in/out
 *       policy of every profile; on Linux the iptables chain policies) are saved in firewall-before-isolation.txt in
 *       the LTDE folder; "release" puts exactly those settings back and removes the isolation rules. Other firewall
 *       rules are never touched, so rules added during the isolation (e.g. a blocked address) stay.</li>
 * </ul>
 * Safety: every value is checked against a strict pattern and commands are started WITHOUT a shell (no injection);
 * the SOC's own address and this computer's addresses cannot be blocked, and the SOC computer cannot isolate itself.
 * Windows only allows these changes to administrators: without admin rights the action is refused with a message.
 */
final class Responder {
    private Responder() {}

    /** The SOC server's address (set by Main from --soc), used by "isolate" to keep the connection to the SOC. */
    static volatile String socIp;

    private static final Pattern IPV4 = Pattern.compile("^((25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1?\\d?\\d)$");
    private static final Pattern IPV6 = Pattern.compile("^[0-9a-fA-F:]{2,39}$");
    private static final Pattern ACCOUNT = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$");

    /** Carries out the action and returns a one-line result for the SOC (never throws). */
    static String run(String action, String target, DeviceInfo me, boolean simulated) {
        try {
            String t = target == null ? "" : target.trim();
            String check = validate(action, t);
            if (check != null) return "Not done on " + me.host + ": " + check;
            List<List<String>> cmds = commands(action, t);
            if (simulated) return "SIMULATED device " + me.host + " - would run: " + describe(cmds);
            if (!me.admin) return "Not done on " + me.host + ": LTDE does not run as administrator there (start its agent as administrator).";
            StringBuilder out = new StringBuilder();
            for (List<String> c : cmds) {
                String[] r = exec(c);
                if (!r[0].equals("0") && !c.contains("delete")) {          // deleting a rule that is not there is fine
                    return "FAILED on " + me.host + " (" + String.join(" ", c) + "): " + r[1].trim();
                }
                out.append(r[1].trim()).append(' ');
            }
            return "Done on " + me.host + ": " + summary(action, t);
        } catch (Exception e) {
            return "FAILED on " + me.host + ": " + e.getMessage();
        }
    }

    /** Returns why the action cannot be done, or null if it is allowed. */
    static String validate(String action, String t) throws Exception {
        switch (action) {
            case "block_ip", "unblock_ip" -> {
                if (!IPV4.matcher(t).matches() && !(IPV6.matcher(t).matches() && t.contains(":"))) return "'" + t + "' is not an IP address";
                if (action.equals("block_ip")) {
                    if (t.equals(socIp)) return "that is the SOC server's own address";
                    InetAddress a = InetAddress.getByName(t);
                    if (a.isLoopbackAddress() || a.isAnyLocalAddress() || NetworkInterface.getByInetAddress(a) != null) {
                        return "that is this computer's own address";
                    }
                }
            }
            case "disable_account", "enable_account" -> {
                if (!ACCOUNT.matcher(t).matches()) return "'" + t + "' is not a valid account name";
                if (t.equalsIgnoreCase(System.getProperty("user.name"))) return "that is the account LTDE itself runs as";
            }
            case "isolate", "release" -> {
                if (action.equals("isolate")) {
                    if (socIp == null || !IPV4.matcher(socIp).matches()) return "the SOC server's address is not known here";
                    if (isLocal(socIp)) return "this is the SOC server itself - it cannot isolate itself";
                }
            }
            default -> {
                return "unknown action '" + action + "'";
            }
        }
        return null;
    }

    /** The commands for an action (each command is a list of arguments - no shell is used). */
    static List<List<String>> commands(String action, String t) {
        return commands(action, t, DeviceInfo.isWindows());
    }

    /** The commands for a Windows ({@code win}) or Linux computer. */
    static List<List<String>> commands(String action, String t, boolean win) {
        List<List<String>> c = new ArrayList<>();
        String rule = "LTDE block " + t;
        switch (action) {
            case "block_ip" -> {
                if (win) {
                    c.add(List.of("netsh", "advfirewall", "firewall", "add", "rule", "name=" + rule, "dir=in", "action=block", "remoteip=" + t));
                    c.add(List.of("netsh", "advfirewall", "firewall", "add", "rule", "name=" + rule, "dir=out", "action=block", "remoteip=" + t));
                } else {
                    c.add(List.of("iptables", "-I", "INPUT", "-s", t, "-j", "DROP"));
                    c.add(List.of("iptables", "-I", "OUTPUT", "-d", t, "-j", "DROP"));
                }
            }
            case "unblock_ip" -> {
                if (win) c.add(List.of("netsh", "advfirewall", "firewall", "delete", "rule", "name=" + rule));
                else {
                    c.add(List.of("iptables", "-D", "INPUT", "-s", t, "-j", "DROP"));
                    c.add(List.of("iptables", "-D", "OUTPUT", "-d", t, "-j", "DROP"));
                }
            }
            case "disable_account" -> c.add(win ? List.of("net", "user", t, "/active:no") : List.of("usermod", "--lock", "--expiredate", "1", t));
            case "enable_account" -> c.add(win ? List.of("net", "user", t, "/active:yes") : List.of("usermod", "--unlock", "--expiredate", "", t));
            case "isolate" -> {
                // first remember this computer's own firewall settings (only once: isolating twice must not save the
                // isolated state over the real one), so "release" can put back exactly what was there before
                String backup = backupFile(win);
                if (win) {
                    String f = backup.replace("'", "''");
                    c.add(List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "if (!(Test-Path '" + f + "')) { Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { ($_.Name, $_.Enabled, "
                                    + "$_.DefaultInboundAction, $_.DefaultOutboundAction) -join ' ' } | Set-Content -Encoding ASCII '" + f + "' }"));
                    c.add(List.of("netsh", "advfirewall", "firewall", "add", "rule", "name=LTDE isolation - SOC", "dir=in", "action=allow", "remoteip=" + socIp));
                    c.add(List.of("netsh", "advfirewall", "firewall", "add", "rule", "name=LTDE isolation - SOC", "dir=out", "action=allow", "remoteip=" + socIp));
                    c.add(List.of("netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"));
                    c.add(List.of("netsh", "advfirewall", "set", "allprofiles", "state", "on"));
                } else {
                    c.add(List.of("sh", "-c", "[ -f \"" + backup + "\" ] || iptables -S | grep '^-P' > \"" + backup + "\""));
                    c.add(List.of("iptables", "-I", "INPUT", "-s", socIp, "-j", "ACCEPT"));
                    c.add(List.of("iptables", "-I", "OUTPUT", "-d", socIp, "-j", "ACCEPT"));
                    c.add(List.of("iptables", "-I", "INPUT", "-i", "lo", "-j", "ACCEPT"));
                    c.add(List.of("iptables", "-I", "OUTPUT", "-o", "lo", "-j", "ACCEPT"));
                    c.add(List.of("iptables", "-P", "INPUT", "DROP"));
                    c.add(List.of("iptables", "-P", "OUTPUT", "DROP"));
                }
            }
            case "release" -> {
                // put back the settings saved by "isolate" (on/off and in/out policy of every profile); only if none
                // were saved (isolated by an older LTDE) fall back to Windows' / Linux's defaults
                String backup = backupFile(win);
                if (win) {
                    String f = backup.replace("'", "''");
                    c.add(List.of("powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "if (Test-Path '" + f + "') { Get-Content '" + f + "' | Where-Object { $_.Trim() } | ForEach-Object { $p = $_.Trim() -split ' '; "
                                    + "Set-NetFirewallProfile -Name $p[0] -Enabled $p[1] -DefaultInboundAction $p[2] -DefaultOutboundAction $p[3] -ErrorAction Stop }; "
                                    + "Remove-Item '" + f + "' } else { netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound | Out-Null }"));
                    c.add(List.of("netsh", "advfirewall", "firewall", "delete", "rule", "name=LTDE isolation - SOC"));
                } else {
                    c.add(List.of("sh", "-c", "if [ -f \"" + backup + "\" ]; then while read -r a chain policy; do iptables -P \"$chain\" \"$policy\"; done < \""
                            + backup + "\" && rm -f \"" + backup + "\"; else iptables -P INPUT ACCEPT; iptables -P OUTPUT ACCEPT; fi"));
                    // remove the rules isolation added (one by one; a rule that is already gone is fine)
                    String soc = socIp != null && IPV4.matcher(socIp).matches()
                            ? "iptables -D INPUT -s " + socIp + " -j ACCEPT; iptables -D OUTPUT -d " + socIp + " -j ACCEPT; " : "";
                    c.add(List.of("sh", "-c", soc + "iptables -D INPUT -i lo -j ACCEPT; iptables -D OUTPUT -o lo -j ACCEPT; true"));
                }
            }
            default -> { }
        }
        return c;
    }

    /** The exact commands, for the confirmation dialog on the SOC. */
    static String describe(List<List<String>> cmds) {
        List<String> parts = new ArrayList<>();
        for (List<String> c : cmds) {
            List<String> q = new ArrayList<>();
            for (String a : c) q.add(a.contains(" ") || a.isEmpty() ? "\"" + a + "\"" : a);
            parts.add(String.join(" ", q));
        }
        return String.join("  ;  ", parts);
    }

    private static String summary(String action, String t) {
        return switch (action) {
            case "block_ip" -> "traffic from and to " + t + " is blocked (firewall rule 'LTDE block " + t + "')";
            case "unblock_ip" -> t + " is no longer blocked";
            case "disable_account" -> "account '" + t + "' is disabled";
            case "enable_account" -> "account '" + t + "' is enabled again";
            case "isolate" -> "the computer is isolated - only the SOC server (" + socIp + ") can still reach it";
            case "release" -> "isolation removed - the computer's previous firewall settings are restored";
            default -> action;
        };
    }

    /**
     * Where "isolate" keeps the computer's own firewall settings until "release": in the LTDE folder of the agent.
     * (When the SOC builds the command preview for a computer of the other OS, that OS's usual LTDE folder is shown.)
     */
    static String backupFile(boolean win) {
        String name = "firewall-before-isolation.txt";
        if (win == DeviceInfo.isWindows()) return MpiSetup.HOME.resolve(name).toString();
        return win ? "C:\\Users\\Public\\LTDE\\" + name : "$HOME/ltde/" + name;
    }

    private static boolean isLocal(String ip) {
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                for (InetAddress a : Collections.list(ni.getInetAddresses())) if (a.getHostAddress().equals(ip)) return true;
            }
        } catch (Exception ignored) { }
        return ip.startsWith("127.");
    }

    /** Runs one command without a shell; returns {exit code, output}. */
    private static String[] exec(List<String> cmd) throws Exception {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        StringBuilder sb = new StringBuilder();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            for (String l; (l = r.readLine()) != null; ) sb.append(l).append(' ');
        }
        if (!p.waitFor(60, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            return new String[]{"-1", "timed out"};
        }
        return new String[]{String.valueOf(p.exitValue()), sb.toString()};
    }
}
