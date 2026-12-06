package ltde;

import java.io.Serializable;

/**
 * One log line after it has been read and understood (parsed).
 * Every kind of log (Windows event, Linux syslog, web server, JSON) becomes this same object,
 * so the rest of the program only has to deal with one format.
 * It is Serializable so MPI can send it from an agent to the SOC server.
 */
public class LogEvent implements Serializable {
    private static final long serialVersionUID = 1L;

    public enum Level { INFO, WARNING, ERROR, CRITICAL }

    public long time;          // when it happened (milliseconds since 1970)
    public String device;      // which computer it came from
    public String source;      // which log: "System", "Security", "auth.log", ...
    public String format;      // "windows", "syslog", "web", "json" or "text"
    public Level level = Level.INFO;
    public String eventId = "";   // Windows event ID, HTTP status or program name
    public String ip;          // remote address involved (may be null)
    public String user;        // user name involved (may be null)
    public String message = "";
}
