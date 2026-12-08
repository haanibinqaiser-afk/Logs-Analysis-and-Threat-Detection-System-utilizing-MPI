package ltde;

import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * A detected threat: what, where, who and the evidence, plus its MITRE ATT&amp;CK mapping.
 * It comes from a built-in rule ({@link Threat}), a correlation rule, or a Sigma rule ({@link Sigma}).
 * Sent over MPI, so it is Serializable. On the SOC server an analyst can work on it (status, assignee, notes);
 * that part is saved in the database ({@link Db}).
 */
public class Alert implements Serializable {
    private static final long serialVersionUID = 2L;

    /** Where an analyst is with this alert. */
    public enum Status {
        NEW("New"), ACKNOWLEDGED("Acknowledged"), IN_PROGRESS("In progress"), RESOLVED("Resolved"), FALSE_POSITIVE("False positive");
        public final String label;

        Status(String label) { this.label = label; }

        @Override public String toString() { return label; }

        /** Still needs attention (not resolved and not a false positive). */
        public boolean open() { return this != RESOLVED && this != FALSE_POSITIVE; }
    }

    public final long time;
    public final String device;
    public final Threat threat;    // the built-in rule, or null for a Sigma rule
    public final String who;       // attacker address or user name
    public final String details;   // the evidence (usually the log message)
    public final String title, explanation, advice, rule;   // rule = "Built-in", "Correlation" or "Sigma: <file>"
    public final Threat.Severity severity;
    public final String tactic, technique;                  // MITRE ATT&CK, e.g. "Execution", "T1059.001"

    // ---- the analyst's work (SOC server only)
    public Status status = Status.NEW;
    public String assignee = "";
    public String notes = "";
    private String id;

    /** Creates an alert of a built-in or correlation rule. Long evidence is cut to 300 characters so alerts stay small over MPI. */
    public Alert(long time, String device, Threat threat, String who, String details) {
        this(time, device, threat, who, details, threat.title, threat.severity, threat.tactic, threat.technique,
                threat.explanation, threat.advice, threat.isCorrelation() ? "Correlation" : "Built-in");
    }

    /** Creates an alert with every field given (used for Sigma rules and when alerts are loaded from the database). */
    public Alert(long time, String device, Threat threat, String who, String details, String title, Threat.Severity severity,
                 String tactic, String technique, String explanation, String advice, String rule) {
        this.time = time;
        this.device = device;
        this.threat = threat;
        this.who = who == null ? "-" : who;
        this.details = details == null ? "" : details.length() > 300 ? details.substring(0, 297) + "..." : details;
        this.title = title;
        this.severity = severity;
        this.tactic = tactic == null ? "" : tactic;
        this.technique = technique == null ? "" : technique;
        this.explanation = explanation == null ? "" : explanation;
        this.advice = advice == null ? "" : advice;
        this.rule = rule;
    }

    /** A stable ID (the same alert found again after a restart gets the same ID, so its status is kept). */
    public String id() {
        if (id == null) {
            try {
                byte[] h = MessageDigest.getInstance("SHA-1").digest((time + "|" + device + "|" + title + "|" + who + "|" + details)
                        .getBytes(StandardCharsets.UTF_8));
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < 12; i++) sb.append(String.format("%02x", h[i]));
                id = sb.toString();
            } catch (Exception e) {
                id = Integer.toHexString((time + device + title + who + details).hashCode());
            }
        }
        return id;
    }

    /** "T1059.001 PowerShell" - the technique ID and its name. */
    public String techniqueLabel() {
        return technique.isEmpty() ? "-" : technique + " " + Mitre.name(technique);
    }
}
