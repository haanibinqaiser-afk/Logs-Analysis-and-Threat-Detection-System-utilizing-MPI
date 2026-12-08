package ltde;

import java.io.Serializable;
import java.util.Map;

/**
 * An order from the SOC server (rank 0) to one MPI process. Rank 0 sends it to every taking part process with
 * MPI point-to-point messages (Isend) at the start of every round; each process answers with one Result.
 */
public class Command implements Serializable {
    private static final long serialVersionUID = 2L;

    public enum Type {
        COLLECT,   // every selected device reads its new logs (or its share of the whole history) and sends them back
        ANALYZE,   // a piece of a log file is analysed in parallel
        PING,      // heartbeat: "are you still there?" (answered at once)
        RESPOND,   // a response action on this computer: block an address, disable an account, isolate the PC
        RENDER,    // fetch the readable Windows message of some events (they were loaded in the fast raw format)
        STOP       // shut down
    }

    public Type type;
    public int round;              // number of the round; the answer carries it, so late answers of old rounds are recognised
    public boolean[] collectFrom;  // COLLECT: collectFrom[rank] = should this rank read its logs?
    public boolean history;        // COLLECT: read the WHOLE history, shared by all ranks of each computer
    public int[] slice, slices;    // history: rank r reads part slice[r] of slices[r] parts of its computer's logs
    public String newerThan, olderThan; // history: only events with newerThan <= time < olderThan (ISO UTC, null = no limit)
    public boolean raw;            // history: use Windows' fast raw format (the readable message is fetched later on demand)
    public int processes;          // ANALYZE: how many ranks take part
    public int threads;            // threads each rank uses
    public String fileName;        // ANALYZE: name of the file (used as the "device" name of its events)
    public boolean keepEvents;     // ANALYZE: send the parsed log lines back (import) or only counts and alerts (speed test)
    public byte[] piece;           // ANALYZE: this rank's piece of the file (its size depends on the rank's CPU cores)
    public Map<String, String> rules; // custom Sigma rules of the SOC (file name -> text), so every computer uses the same rules
    public String action, target;  // RESPOND: e.g. "block_ip" + "203.0.113.9"
    public String channel;         // RENDER: Windows log name
    public long[] recordIds;       // RENDER: record numbers to fetch

    /** Creates an order of the given type; Cluster fills in the other fields before it is sent. */
    public Command(Type type) {
        this.type = type;
    }

    /** A copy of this order (the shared fields), so each rank can get its own piece. */
    Command copy() {
        Command c = new Command(type);
        c.round = round; c.collectFrom = collectFrom; c.history = history; c.slice = slice; c.slices = slices;
        c.newerThan = newerThan; c.olderThan = olderThan; c.raw = raw; c.processes = processes; c.threads = threads;
        c.fileName = fileName; c.keepEvents = keepEvents; c.rules = rules; c.action = action; c.target = target;
        c.channel = channel; c.recordIds = recordIds;
        return c;
    }
}
