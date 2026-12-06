package ltde;

import java.io.Serializable;

/**
 * An order from the SOC server (rank 0) to all MPI processes.
 * Rank 0 sends it to everybody with MPI Bcast at the start of every round.
 */
public class Command implements Serializable {
    private static final long serialVersionUID = 1L;

    public enum Type {
        COLLECT,   // every selected device reads its new logs and sends them back
        ANALYZE,   // a log file is split between the processes and analysed in parallel
        STOP       // shut down
    }

    public Type type;
    public boolean[] collectFrom;  // COLLECT: collectFrom[rank] = should this rank read its logs?
    public boolean history;        // COLLECT: read the WHOLE history, shared by all ranks of each computer
    public int[] slice, slices;    // history: rank r reads part slice[r] of slices[r] parts of its computer's logs
    public int processes;          // ANALYZE: how many ranks take part (the rest get an empty piece)
    public int threads;            // threads each rank uses
    public String fileName;        // ANALYZE: name of the file (used as the "device" name of its events)
    public boolean keepEvents;     // ANALYZE: send the parsed log lines back (import) or only counts and alerts (speed test)

    /** Creates an order of the given type; Cluster fills in the other fields before it is broadcast. */
    public Command(Type type) {
        this.type = type;
    }
}
