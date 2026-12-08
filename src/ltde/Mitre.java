package ltde;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * MITRE ATT&amp;CK (Enterprise): the tactics in the order of an attack, and the names of the techniques LTDE's
 * rules refer to. Used for the ATT&amp;CK coverage matrix and to show readable technique names.
 */
public final class Mitre {
    private Mitre() {}

    /** The 14 tactics (columns of the ATT&amp;CK matrix), in attack order. */
    public static final List<String> TACTICS = List.of("Reconnaissance", "Resource Development", "Initial Access", "Execution",
            "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
            "Collection", "Command and Control", "Exfiltration", "Impact");

    private static final Map<String, String> NAMES = new LinkedHashMap<>();

    static {
        String[][] t = {
                {"T1003", "OS Credential Dumping"}, {"T1003.001", "LSASS Memory"}, {"T1005", "Data from Local System"},
                {"T1021", "Remote Services"}, {"T1021.001", "Remote Desktop Protocol"}, {"T1021.002", "SMB/Windows Admin Shares"},
                {"T1021.004", "SSH"}, {"T1046", "Network Service Discovery"}, {"T1047", "Windows Management Instrumentation"},
                {"T1048", "Exfiltration Over Alternative Protocol"}, {"T1053", "Scheduled Task/Job"}, {"T1053.003", "Cron"},
                {"T1053.005", "Scheduled Task"}, {"T1059", "Command and Scripting Interpreter"}, {"T1059.001", "PowerShell"},
                {"T1059.003", "Windows Command Shell"}, {"T1059.004", "Unix Shell"}, {"T1070", "Indicator Removal"},
                {"T1070.001", "Clear Windows Event Logs"}, {"T1070.002", "Clear Linux or Mac System Logs"},
                {"T1078", "Valid Accounts"}, {"T1078.003", "Local Accounts"}, {"T1083", "File and Directory Discovery"},
                {"T1087", "Account Discovery"}, {"T1087.001", "Local Account"}, {"T1087.002", "Domain Account"},
                {"T1098", "Account Manipulation"}, {"T1105", "Ingress Tool Transfer"}, {"T1110", "Brute Force"},
                {"T1110.001", "Password Guessing"}, {"T1110.003", "Password Spraying"}, {"T1112", "Modify Registry"},
                {"T1136", "Create Account"}, {"T1136.001", "Local Account"}, {"T1189", "Drive-by Compromise"},
                {"T1190", "Exploit Public-Facing Application"}, {"T1204", "User Execution"}, {"T1218", "System Binary Proxy Execution"},
                {"T1218.005", "Mshta"}, {"T1218.010", "Regsvr32"}, {"T1218.011", "Rundll32"}, {"T1482", "Domain Trust Discovery"},
                {"T1486", "Data Encrypted for Impact"}, {"T1490", "Inhibit System Recovery"}, {"T1505.003", "Web Shell"},
                {"T1543.003", "Windows Service"}, {"T1547.001", "Registry Run Keys / Startup Folder"},
                {"T1548.003", "Sudo and Sudo Caching"}, {"T1558.003", "Kerberoasting"}, {"T1562", "Impair Defenses"},
                {"T1562.001", "Disable or Modify Tools"}, {"T1562.002", "Disable Windows Event Logging"},
                {"T1562.004", "Disable or Modify System Firewall"}, {"T1566.001", "Spearphishing Attachment"},
                {"T1571", "Non-Standard Port"}, {"T1595", "Active Scanning"}, {"T1595.003", "Wordlist Scanning"},
                {"T1027", "Obfuscated Files or Information"}, {"T1033", "System Owner/User Discovery"},
                {"T1082", "System Information Discovery"}, {"T1071.004", "DNS"}, {"T1569.002", "Service Execution"}};
        for (String[] p : t) NAMES.put(p[0], p[1]);
    }

    /** The technique's name, e.g. "PowerShell" for T1059.001 ("" if unknown). */
    public static String name(String technique) {
        return NAMES.getOrDefault(technique.toUpperCase(Locale.ROOT), "");
    }

    // ------------------------------------------------------------------ what the technique is and how to defend

    /** Plain-language description of what attackers do with each technique (sub-techniques fall back to their parent). */
    private static final Map<String, String> ABOUT = new LinkedHashMap<>();
    /** ATT&amp;CK mitigation IDs per technique (from attack.mitre.org; sub-techniques fall back to their parent). */
    private static final Map<String, String[]> MITIGATIONS = new LinkedHashMap<>();
    /** Every mitigation: {name, what to do in practice}. */
    private static final Map<String, String[]> MITIGATION_INFO = new LinkedHashMap<>();

    static {
        String[][] about = {
                {"T1003", "Attackers copy passwords or password hashes out of the operating system (for example from LSASS memory) to sign in as other users."},
                {"T1021", "Attackers use legitimate remote access (Remote Desktop, SSH, admin shares) with stolen accounts to move from one computer to the next."},
                {"T1027", "Attackers hide or encode their commands and files (for example Base64-encoded PowerShell) so they are harder to read and detect."},
                {"T1033", "Attackers check which user they are running as and who is signed in, to plan their next steps."},
                {"T1053", "Attackers register scheduled tasks or cron jobs so their program runs again automatically, even after a restart."},
                {"T1059", "Attackers run commands through command interpreters such as PowerShell, cmd.exe or a Unix shell."},
                {"T1070", "Attackers delete or clear logs and other traces to hide what they did."},
                {"T1078", "Attackers sign in with a real, valid account (guessed, stolen or bought), so their activity looks like normal use."},
                {"T1082", "Attackers collect details about the system (version, patches, hardware) to choose their next tools."},
                {"T1083", "Attackers look for files and folders, often trying to read private files such as password or configuration files."},
                {"T1087", "Attackers list user and administrator accounts to find valuable targets."},
                {"T1098", "Attackers change accounts, for example adding a user to the Administrators group, to keep or raise their access."},
                {"T1105", "Attackers download extra tools or malware onto the computer they control."},
                {"T1110", "Attackers try many passwords (guessing, spraying, or stolen password lists) until one works."},
                {"T1110.003", "Attackers try one or two common passwords against many different accounts, staying under lockout limits."},
                {"T1112", "Attackers change Windows registry settings to hide, persist or weaken security."},
                {"T1136", "Attackers create a new account so they can come back later even if the original hole is closed."},
                {"T1189", "Attackers put malicious script into web pages so it runs in visitors' browsers."},
                {"T1190", "Attackers exploit a weakness in an internet-facing application (website, web server, VPN) to get in."},
                {"T1204", "A user is tricked into running a malicious file or link, or malware is found running on the computer."},
                {"T1218", "Attackers abuse trusted Windows programs (rundll32, regsvr32, mshta, certutil...) to run their code past security tools."},
                {"T1482", "Attackers map trust relationships between Windows domains to find paths to other networks."},
                {"T1486", "Attackers encrypt files to make them unusable and demand a ransom (ransomware)."},
                {"T1490", "Attackers delete backups and shadow copies so the victim cannot recover - usually right before ransomware."},
                {"T1505", "Attackers install a web shell on a web server - a small script that lets them run commands through the website."},
                {"T1543", "Attackers install a service (a background program) so their malware starts automatically with the system."},
                {"T1547", "Attackers add their program to Run keys or the Startup folder so it starts every time a user signs in."},
                {"T1548", "Attackers abuse sudo or similar mechanisms to run commands with administrator (root) rights."},
                {"T1558", "Attackers request Kerberos service tickets and crack them offline to get service-account passwords (Kerberoasting)."},
                {"T1562", "Attackers switch off or weaken defences - antivirus, firewall or logging - so they are not stopped or seen."},
                {"T1566", "Attackers send e-mails with malicious attachments or links (phishing) to get a first foothold."},
                {"T1569", "Attackers run their program as a Windows service to execute it with system rights."},
                {"T1571", "Attackers communicate over unusual ports to avoid network filters."},
                {"T1595", "Attackers scan systems from the internet (vulnerability scanners, wordlists) to find weaknesses to exploit."},
                {"T1071", "Attackers hide their command-and-control traffic inside normal protocols such as DNS or HTTPS."},
                {"T1046", "Attackers scan the internal network to find other computers and services to attack."},
                {"T1047", "Attackers use WMI to run commands on local or remote Windows computers."},
                {"T1048", "Attackers send stolen data out over an unusual protocol."},
                {"T1005", "Attackers collect files and data from the local computer."}};
        for (String[] a : about) ABOUT.put(a[0], a[1]);

        String[][] info = {
                {"M1013", "Application Developer Guidance", "Developers validate and escape all user input and use parameterised database queries."},
                {"M1015", "Active Directory Configuration", "Use AES-only Kerberos encryption and review domain trusts and service accounts."},
                {"M1016", "Vulnerability Scanning", "Scan internet-facing systems regularly and fix what is found."},
                {"M1017", "User Training", "Teach users to recognise phishing and to report unexpected attachments and prompts."},
                {"M1018", "User Account Management", "Give users only the rights they need; remove old and unused accounts."},
                {"M1021", "Restrict Web-Based Content", "Block risky downloads, scripts and file types at the web proxy or browser."},
                {"M1022", "Restrict File and Directory Permissions", "Make sure only administrators can change security settings, logs and program folders."},
                {"M1024", "Restrict Registry Permissions", "Protect security-related registry keys so normal users cannot change them."},
                {"M1025", "Privileged Process Integrity", "Turn on LSA protection (RunAsPPL) so LSASS memory cannot be read."},
                {"M1026", "Privileged Account Management", "Limit who is administrator, use separate admin accounts and never use them for e-mail or browsing."},
                {"M1027", "Password Policies", "Require long passwords (at least 12-15 characters) and block common or leaked passwords."},
                {"M1028", "Operating System Configuration", "Harden Windows/Linux settings with a security baseline (for example CIS or Microsoft baselines)."},
                {"M1029", "Remote Data Storage", "Forward logs to a central server (like this SOC) so deleting them locally does not hide anything."},
                {"M1030", "Network Segmentation", "Separate servers, workstations and internet-facing systems so one breach cannot reach everything."},
                {"M1031", "Network Intrusion Prevention", "Use an IPS / web application firewall to block known attack traffic."},
                {"M1032", "Multi-factor Authentication", "Require a second factor (app, token) for remote access and all administrator sign-ins."},
                {"M1035", "Limit Access to Resource Over Network", "Allow Remote Desktop / SSH only through a VPN or gateway, and only for the people who need it."},
                {"M1036", "Account Use Policies", "Lock accounts after several wrong passwords and restrict sign-in times and places."},
                {"M1037", "Filter Network Traffic", "Block outgoing connections the business does not need, especially unusual ports."},
                {"M1038", "Execution Prevention", "Allow only approved programs and scripts (AppLocker / Windows Defender Application Control)."},
                {"M1040", "Behavior Prevention on Endpoint", "Turn on Microsoft Defender attack surface reduction (ASR) rules or an EDR."},
                {"M1041", "Encrypt Sensitive Information", "Encrypt sensitive data and use strong encryption types for authentication."},
                {"M1042", "Disable or Remove Feature or Program", "Turn off features that are not needed (old PowerShell v2, unused remote access, macros)."},
                {"M1045", "Code Signing", "Allow only signed PowerShell scripts and drivers (execution policy AllSigned)."},
                {"M1047", "Audit", "Regularly review services, tasks, accounts and security settings; alert on changes."},
                {"M1048", "Application Isolation and Sandboxing", "Run web applications and browsers isolated (containers, sandbox) so a breach stays contained."},
                {"M1049", "Antivirus/Antimalware", "Keep Microsoft Defender (or another antivirus) on, updated and tamper-protected."},
                {"M1050", "Exploit Protection", "Turn on exploit protection and use a web application firewall in front of websites."},
                {"M1051", "Update Software", "Install security updates quickly, starting with internet-facing systems."},
                {"M1053", "Data Backup", "Keep offline or immutable backups and test that they can be restored."},
                {"M1054", "Software Configuration", "Configure e-mail and Office securely (block macros from the internet, SPF/DKIM/DMARC)."},
                {"M1056", "Pre-compromise", "Reduce what is visible from the internet: close unused ports and hide version banners."}};
        for (String[] m : info) MITIGATION_INFO.put(m[0], new String[]{m[1], m[2]});

        String[][] map = {
                {"T1003", "M1043 M1040 M1025 M1027 M1026 M1017"}, {"T1021", "M1032 M1035 M1030 M1026 M1018 M1042"},
                {"T1021.004", "M1042 M1032 M1018 M1035"}, {"T1027", "M1049 M1040"}, {"T1033", "M1028"},
                {"T1053", "M1047 M1028 M1026 M1018"}, {"T1059", "M1038 M1040 M1042 M1045 M1049 M1026"},
                {"T1059.004", "M1038 M1022 M1026"}, {"T1070", "M1029 M1022 M1041"}, {"T1078", "M1032 M1036 M1027 M1026 M1018 M1015"},
                {"T1082", "M1028"}, {"T1083", "M1022 M1013"}, {"T1087", "M1028 M1018"}, {"T1098", "M1032 M1026 M1030 M1028 M1018"},
                {"T1105", "M1031 M1037"}, {"T1110", "M1036 M1032 M1027 M1018"}, {"T1112", "M1024"},
                {"T1136", "M1032 M1030 M1028 M1026"}, {"T1189", "M1013 M1048 M1050 M1021 M1051"},
                {"T1190", "M1013 M1048 M1050 M1030 M1026 M1051 M1016"}, {"T1204", "M1038 M1040 M1031 M1021 M1017 M1049"},
                {"T1218", "M1042 M1038 M1050 M1026 M1021"}, {"T1482", "M1015 M1030"}, {"T1486", "M1053 M1040"},
                {"T1490", "M1053 M1028"}, {"T1505", "M1026 M1042 M1022"}, {"T1543", "M1047 M1040 M1026 M1018 M1022"},
                {"T1547", "M1047 M1038"}, {"T1548", "M1026 M1028 M1022"}, {"T1558", "M1041 M1027 M1026 M1015"},
                {"T1562", "M1022 M1024 M1018 M1047 M1049"}, {"T1566", "M1049 M1031 M1054 M1017 M1021"}, {"T1569", "M1040 M1026 M1022"},
                {"T1571", "M1031 M1030 M1037"}, {"T1595", "M1056 M1031"}, {"T1071", "M1031 M1037"}, {"T1046", "M1030 M1042 M1031"},
                {"T1047", "M1040 M1026 M1038"}, {"T1048", "M1037 M1030 M1031"}, {"T1005", "M1057"}};
        MITIGATION_INFO.put("M1043", new String[]{"Credential Access Protection", "Turn on Credential Guard so passwords in memory are protected."});
        MITIGATION_INFO.put("M1057", new String[]{"Data Loss Prevention", "Detect and block sensitive data leaving the organisation."});
        for (String[] m : map) MITIGATIONS.put(m[0], m[1].split(" "));
    }

    /** What attackers do with this technique, in plain words ("" if unknown). */
    public static String about(String technique) {
        String t = technique.toUpperCase(Locale.ROOT);
        String s = ABOUT.get(t);
        return s != null ? s : ABOUT.getOrDefault(t.contains(".") ? t.substring(0, t.indexOf('.')) : t, "");
    }

    /** The ATT&amp;CK mitigations of a technique: each {id, name, what to do}. Empty if unknown. */
    public static List<String[]> mitigations(String technique) {
        String t = technique.toUpperCase(Locale.ROOT);
        String[] ids = MITIGATIONS.get(t);
        if (ids == null && t.contains(".")) ids = MITIGATIONS.get(t.substring(0, t.indexOf('.')));
        List<String[]> out = new java.util.ArrayList<>();
        if (ids != null) for (String id : ids) {
            String[] i = MITIGATION_INFO.get(id);
            if (i != null) out.add(new String[]{id, i[0], i[1]});
        }
        return out;
    }

    /** The technique's page on attack.mitre.org, e.g. .../techniques/T1059/001/ */
    public static String url(String technique) {
        return "https://attack.mitre.org/techniques/" + technique.toUpperCase(Locale.ROOT).replace('.', '/') + "/";
    }

    /**
     * Turns a Sigma tag such as "attack.credential_access" or "attack.defense-evasion" into the tactic's name
     * ("Credential Access"), or null if the tag is not a tactic.
     */
    public static String tacticOfTag(String tag) {
        if (!tag.startsWith("attack.")) return null;
        String t = tag.substring(7).replace('_', ' ').replace('-', ' ').trim();
        for (String tactic : TACTICS) if (tactic.equalsIgnoreCase(t)) return tactic;
        return null;
    }

    /** Turns a Sigma tag such as "attack.t1059.001" into "T1059.001", or null if it is not a technique. */
    public static String techniqueOfTag(String tag) {
        if (!tag.matches("(?i)attack\\.t\\d{4}(\\.\\d{3})?")) return null;
        return tag.substring(7).toUpperCase(Locale.ROOT);
    }
}
