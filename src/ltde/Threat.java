package ltde;

/**
 * Every kind of threat LTDE's built-in rules can detect, with a simple explanation, advice and its
 * MITRE ATT&amp;CK tactic and technique (the industry's common list of attacker behaviour).
 * Sigma rules (see {@link Sigma}) add more detections with their own titles and ATT&amp;CK tags.
 */
public enum Threat {
    // ---- found in web server / application logs
    SQL_INJECTION(Severity.CRITICAL, "Database hacking attempt", "Initial Access", "T1190",
            "Someone sent crafted text to a website to trick its database (e.g. ' OR '1'='1).",
            "Use parameterised queries in the website and block the source address."),
    XSS(Severity.HIGH, "Script injection (XSS)", "Initial Access", "T1189",
            "Someone tried to put JavaScript into a web page so it runs in other visitors' browsers.",
            "Escape user input in the website and block the source address."),
    PATH_TRAVERSAL(Severity.HIGH, "Attempt to read private files", "Discovery", "T1083",
            "A request used '../' tricks to reach files such as /etc/passwd.",
            "Make sure the web server cannot serve files outside its folder."),
    COMMAND_INJECTION(Severity.CRITICAL, "Attempt to run commands on the server", "Execution", "T1059",
            "Someone tried to make the server run system commands (like whoami or wget).",
            "Urgent: check the targeted page and never pass user input to a shell."),
    HACKING_TOOL(Severity.MEDIUM, "Hacking tool detected", "Reconnaissance", "T1595",
            "Requests came from an automated attack tool (sqlmap, nikto, nmap...).",
            "Block the address and keep software up to date."),
    BRUTE_FORCE(Severity.HIGH, "Password guessing attack", "Credential Access", "T1110",
            "One address (or user) failed to log in many times - someone is guessing passwords.",
            "Block the address, use strong passwords and turn on account lockout."),

    // ---- found in Windows event logs
    MALWARE(Severity.CRITICAL, "Malware found by Windows Defender", "Execution", "T1204",
            "Microsoft Defender detected a malicious or unwanted program.",
            "Open Windows Security > Protection history and make sure it was removed."),
    ANTIVIRUS_OFF(Severity.HIGH, "Antivirus protection turned off", "Defense Evasion", "T1562.001",
            "Real-time protection in Microsoft Defender was switched off. Malware often does this.",
            "Turn protection back on and find out who switched it off."),
    LOG_CLEARED(Severity.HIGH, "A log was erased", "Defense Evasion", "T1070.001",
            "Someone cleared a Windows event log. Attackers do this to hide their tracks.",
            "Find out who cleared it and why."),
    NEW_USER(Severity.MEDIUM, "New user account created", "Persistence", "T1136",
            "A new Windows user account was created.",
            "If nobody in your team created it, disable it and investigate."),
    ADMIN_ADDED(Severity.HIGH, "User given administrator rights", "Privilege Escalation", "T1098",
            "Someone was added to the Administrators group.",
            "Remove the user from the group if this was not expected."),
    ACCOUNT_LOCKOUT(Severity.MEDIUM, "Account locked out", "Credential Access", "T1110",
            "Windows locked an account after too many wrong passwords.",
            "Find out who was trying to sign in before unlocking it."),
    NEW_SERVICE(Severity.LOW, "New background service installed", "Persistence", "T1543.003",
            "A program installed a Windows service. Usually normal software, but malware does this too.",
            "Check that you recognise the service name and its program path."),
    SUSPICIOUS_POWERSHELL(Severity.HIGH, "Suspicious PowerShell script", "Execution", "T1059.001",
            "A PowerShell script downloaded and ran code, ran hidden encoded commands or tried to disable antivirus.",
            "Find out which program ran it. If unknown, disconnect the PC and scan it."),
    NEW_SCHEDULED_TASK(Severity.MEDIUM, "New scheduled task created", "Persistence", "T1053.005",
            "A program registered a task that Windows will run automatically. Malware uses this to start again after a restart.",
            "Open Task Scheduler and check that you recognise the task and the program it runs."),
    FIREWALL_OFF(Severity.HIGH, "Firewall turned off or reset", "Defense Evasion", "T1562.004",
            "Windows Defender Firewall was switched off for a network profile, or all its rules were deleted, so the computer is less protected.",
            "Turn the firewall back on (Windows Security > Firewall) and find out who changed it."),
    REMOTE_LOGIN(Severity.MEDIUM, "Remote Desktop sign-in", "Lateral Movement", "T1021.001",
            "Someone signed in to this computer over Remote Desktop.",
            "Make sure this was an expected person and address."),

    // ---- correlation rules: found by combining several events inside a time window (see Correlator)
    ACCOUNT_COMPROMISE(Severity.CRITICAL, "Password guessing succeeded", "Initial Access", "T1078",
            "Many failed logins were followed by a SUCCESSFUL login from the same address or user within a few minutes - the attacker probably guessed the password.",
            "Disable the account or reset its password now, block the address and check what the account did after logging in."),
    PASSWORD_SPRAY(Severity.HIGH, "Password spraying", "Credential Access", "T1110.003",
            "One address tried to log in to many DIFFERENT accounts within a few minutes (one or two passwords against many users).",
            "Block the address and check whether any of those accounts logged in successfully."),
    LATERAL_MOVEMENT(Severity.HIGH, "Account moving between computers", "Lateral Movement", "T1021",
            "The same account logged in remotely to several different computers within a short time - typical of an attacker spreading through the network.",
            "Confirm with the account owner; if unexpected, disable the account and isolate the computers it reached."),
    ATTACK_CHAIN(Severity.CRITICAL, "Protection switched off, then persistence installed", "Defense Evasion", "T1562",
            "On the same computer, a protection (antivirus, firewall or logging) was switched off and shortly afterwards something was installed to run automatically (service, task, user) or a suspicious script ran. This sequence is typical of malware or an intruder.",
            "Isolate the computer, turn the protection back on and inspect the new service / task / account.");

    public enum Severity { LOW, MEDIUM, HIGH, CRITICAL }

    public final Severity severity;
    public final String title, explanation, advice;
    /** MITRE ATT&amp;CK tactic (column of the matrix) and technique ID, e.g. "Credential Access" and "T1110". */
    public final String tactic, technique;

    /** Each threat constant gets its severity, plain title, ATT&amp;CK mapping, explanation and advice. */
    Threat(Severity severity, String title, String tactic, String technique, String explanation, String advice) {
        this.severity = severity;
        this.title = title;
        this.tactic = tactic;
        this.technique = technique;
        this.explanation = explanation;
        this.advice = advice;
    }

    /** True for the rules that combine several events (shown as "correlation" in the coverage matrix). */
    public boolean isCorrelation() {
        return this == ACCOUNT_COMPROMISE || this == PASSWORD_SPRAY || this == LATERAL_MOVEMENT || this == ATTACK_CHAIN;
    }
}
