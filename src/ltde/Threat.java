package ltde;

/** Every kind of threat LTDE can detect, with a simple explanation and advice. */
public enum Threat {
    // ---- found in web server / application logs
    SQL_INJECTION(Severity.CRITICAL, "Database hacking attempt",
            "Someone sent crafted text to a website to trick its database (e.g. ' OR '1'='1).",
            "Use parameterised queries in the website and block the source address."),
    XSS(Severity.HIGH, "Script injection (XSS)",
            "Someone tried to put JavaScript into a web page so it runs in other visitors' browsers.",
            "Escape user input in the website and block the source address."),
    PATH_TRAVERSAL(Severity.HIGH, "Attempt to read private files",
            "A request used '../' tricks to reach files such as /etc/passwd.",
            "Make sure the web server cannot serve files outside its folder."),
    COMMAND_INJECTION(Severity.CRITICAL, "Attempt to run commands on the server",
            "Someone tried to make the server run system commands (like whoami or wget).",
            "Urgent: check the targeted page and never pass user input to a shell."),
    HACKING_TOOL(Severity.MEDIUM, "Hacking tool detected",
            "Requests came from an automated attack tool (sqlmap, nikto, nmap...).",
            "Block the address and keep software up to date."),
    BRUTE_FORCE(Severity.HIGH, "Password guessing attack",
            "One address (or user) failed to log in many times - someone is guessing passwords.",
            "Block the address, use strong passwords and turn on account lockout."),

    // ---- found in Windows event logs
    MALWARE(Severity.CRITICAL, "Malware found by Windows Defender",
            "Microsoft Defender detected a malicious or unwanted program.",
            "Open Windows Security > Protection history and make sure it was removed."),
    ANTIVIRUS_OFF(Severity.HIGH, "Antivirus protection turned off",
            "Real-time protection in Microsoft Defender was switched off. Malware often does this.",
            "Turn protection back on and find out who switched it off."),
    LOG_CLEARED(Severity.HIGH, "A log was erased",
            "Someone cleared a Windows event log. Attackers do this to hide their tracks.",
            "Find out who cleared it and why."),
    NEW_USER(Severity.MEDIUM, "New user account created",
            "A new Windows user account was created.",
            "If nobody in your team created it, disable it and investigate."),
    ADMIN_ADDED(Severity.HIGH, "User given administrator rights",
            "Someone was added to the Administrators group.",
            "Remove the user from the group if this was not expected."),
    ACCOUNT_LOCKOUT(Severity.MEDIUM, "Account locked out",
            "Windows locked an account after too many wrong passwords.",
            "Find out who was trying to sign in before unlocking it."),
    NEW_SERVICE(Severity.LOW, "New background service installed",
            "A program installed a Windows service. Usually normal software, but malware does this too.",
            "Check that you recognise the service name and its program path."),
    SUSPICIOUS_POWERSHELL(Severity.HIGH, "Suspicious PowerShell script",
            "A PowerShell script downloaded and ran code, ran hidden encoded commands or tried to disable antivirus.",
            "Find out which program ran it. If unknown, disconnect the PC and scan it."),
    NEW_SCHEDULED_TASK(Severity.MEDIUM, "New scheduled task created",
            "A program registered a task that Windows will run automatically. Malware uses this to start again after a restart.",
            "Open Task Scheduler and check that you recognise the task and the program it runs."),
    FIREWALL_OFF(Severity.HIGH, "Firewall turned off or reset",
            "Windows Defender Firewall was switched off for a network profile, or all its rules were deleted, so the computer is less protected.",
            "Turn the firewall back on (Windows Security > Firewall) and find out who changed it."),
    REMOTE_LOGIN(Severity.MEDIUM, "Remote Desktop sign-in",
            "Someone signed in to this computer over Remote Desktop.",
            "Make sure this was an expected person and address.");

    public enum Severity { LOW, MEDIUM, HIGH, CRITICAL }

    public final Severity severity;
    public final String title, explanation, advice;

    /** Each threat constant gets its severity, plain title, explanation and advice. */
    Threat(Severity severity, String title, String explanation, String advice) {
        this.severity = severity;
        this.title = title;
        this.explanation = explanation;
        this.advice = advice;
    }
}
