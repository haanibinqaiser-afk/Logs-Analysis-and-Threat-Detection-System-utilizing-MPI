package ltde;

import java.io.Serializable;

/** A detected threat: what, where, who and the evidence. Sent over MPI, so it is Serializable. */
public class Alert implements Serializable {
    private static final long serialVersionUID = 1L;

    public final long time;
    public final String device;
    public final Threat threat;
    public final String who;       // attacker address or user name
    public final String details;   // the evidence (usually the log message)

    /** Creates an alert. Long evidence is cut to 300 characters so alerts stay small when they are sent over MPI. */
    public Alert(long time, String device, Threat threat, String who, String details) {
        this.time = time;
        this.device = device;
        this.threat = threat;
        this.who = who == null ? "-" : who;
        this.details = details.length() > 300 ? details.substring(0, 297) + "..." : details;
    }
}
