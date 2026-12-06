package ltde;

import mpi.MPI;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * ALL the MPI code of the project is in this class.
 *
 * Every computer runs the same program as one MPI process. Rank 0 is the SOC server (it shows the window),
 * the other ranks are agents that wait for orders. Every "round" has the same shape:
 * <pre>
 *   rank 0 (SOC server)                         every rank 0 .. N-1
 *   ------------------------------------------  ------------------------------------------
 *   1. MPI Bcast   the Command  -------------->  receive the Command
 *   2. MPI Scatter file pieces (ANALYZE only) ->  receive my piece
 *                                                3. do my part with a thread pool (PARALLEL)
 *   4. MPI Gather  all Results  <--------------  send my Result
 * </pre>
 * Because every rank calls Bcast / Scatter / Gather in the same order, the calls always match up.
 * On rank 0 only one thread (the main thread) ever calls MPI.
 */
public class Cluster {
    public static final int ROOT = 0;
    private static final int KEEP_EVENTS = Integer.MAX_VALUE;   // no limit: every parsed log line is sent back

    public final int rank, size;
    public final DeviceInfo me;
    public DeviceInfo[] devices;                      // rank 0: one entry per rank
    private final Collector collector = new Collector();

    /** Reads this process's rank and the number of processes from MPI, and describes the computer it runs on. */
    public Cluster() {
        rank = MPI.COMM_WORLD.Rank();
        size = MPI.COMM_WORLD.Size();
        me = DeviceInfo.ofThisMachine(rank);
    }

    /** Start-up (all ranks): every rank tells rank 0 who it is (Gather), then learns if it collects logs (Scatter). */
    public void introduce() {
        Object[] mine = {me};
        Object[] all = new Object[size];
        MPI.COMM_WORLD.Gather(mine, 0, 1, MPI.OBJECT, all, 0, 1, MPI.OBJECT, ROOT);

        int[] collectorFlags = new int[size];
        if (rank == ROOT) {
            devices = new DeviceInfo[size];
            Set<String> seenHosts = new HashSet<>();
            for (int r = 0; r < size; r++) {
                devices[r] = (DeviceInfo) all[r];
                devices[r].collector = seenHosts.add(devices[r].host);   // first rank on each computer
                collectorFlags[r] = devices[r].collector ? 1 : 0;
            }
        }
        int[] myFlag = new int[1];
        MPI.COMM_WORLD.Scatter(collectorFlags, 0, 1, MPI.INT, myFlag, 0, 1, MPI.INT, ROOT);
        me.collector = myFlag[0] == 1;
    }

    // ------------------------------------------------------------------ used by rank 0 (the SOC server)

    /** One live-collection round. Returns one Result per rank. */
    public Analyzer.Result[] collect(boolean[] fromRanks, int threads) throws Exception {
        Command c = new Command(Command.Type.COLLECT);
        c.collectFrom = fromRanks;
        c.threads = threads;
        broadcast(c);
        return collectRound(c);
    }

    /**
     * Loads the WHOLE log history of the selected computers. All ranks on a computer share its logs:
     * rank r reads part slice[r] of slices[r] (by record number), each with {@code threads} wevtutil readers.
     */
    public Analyzer.Result[] history(int[] slice, int[] slices, int threads) throws Exception {
        Command c = new Command(Command.Type.COLLECT);
        c.history = true;
        c.slice = slice;
        c.slices = slices;
        c.threads = threads;
        broadcast(c);
        return collectRound(c);
    }

    /** One distributed analysis of a file: split it between {@code processes} ranks, each using {@code threads} threads. */
    public Analyzer.Result[] analyze(byte[] file, String fileName, int processes, int threads, boolean keepEvents) throws Exception {
        Command c = new Command(Command.Type.ANALYZE);
        c.processes = Math.max(1, Math.min(processes, size));
        c.threads = threads;
        c.fileName = fileName;
        c.keepEvents = keepEvents;
        broadcast(c);
        return analyzeRound(c, file);
    }

    /** Tells all agents to stop. */
    public void stopAll() {
        broadcast(new Command(Command.Type.STOP));
    }

    // ------------------------------------------------------------------ used by the agents (rank > 0)

    /** Agents wait here for orders until the SOC server sends STOP. */
    public void agentLoop() throws Exception {
        while (true) {
            Command c = broadcast(null);
            switch (c.type) {
                case COLLECT -> collectRound(c);
                case ANALYZE -> analyzeRound(c, null);
                case STOP -> { return; }
            }
        }
    }

    // ------------------------------------------------------------------ the rounds (run by EVERY rank)

    /** Step 1: rank 0 sends the command, everybody else receives it. */
    private Command broadcast(Command c) {
        Object[] buffer = {c};
        MPI.COMM_WORLD.Bcast(buffer, 0, 1, MPI.OBJECT, ROOT);
        return (Command) buffer[0];
    }

    /** A COLLECT round, run by EVERY rank: if this rank was chosen it reads logs (its slice of the whole history, or only new records), analyses them with the thread pool, then all results are gathered on rank 0. */
    private Analyzer.Result[] collectRound(Command c) throws Exception {
        Analyzer.Result mine = new Analyzer.Result();
        List<Collector.Batch> batches = null;
        long start = System.currentTimeMillis();
        if (c.history && c.slices[rank] > 0) {
            batches = collector.history(c.slice[rank], c.slices[rank], c.threads, me.collector);   // my share of the history
        } else if (!c.history && c.collectFrom[rank]) {
            batches = collector.collectNew(c.threads);                                            // only new records
        }
        if (batches != null) {
            for (Collector.Batch b : batches) {
                if (!b.lines().isEmpty()) mine.merge(Analyzer.analyze(b.lines(), me.host, b.source(), c.threads, KEEP_EVENTS));
            }
            if (me.collector) {
                mine.notes.addAll(collector.notes());
                mine.sources.addAll(collector.sources());
            }
            mine.computeMs = Math.max(1, System.currentTimeMillis() - start);
        }
        return gather(mine);
    }

    /** An ANALYZE round, run by EVERY rank: Scatter the file pieces, analyse my piece with the thread pool, Gather the results on rank 0. */
    private Analyzer.Result[] analyzeRound(Command c, byte[] file) throws Exception {
        // Step 2: rank 0 cuts the file into pieces (at line ends) and Scatters one piece to each rank.
        Object[] pieces = new Object[size];
        if (rank == ROOT) {
            List<byte[]> parts = splitAtLines(file, c.processes);
            for (int r = 0; r < size; r++) pieces[r] = r < parts.size() ? parts.get(r) : new byte[0];
        }
        Object[] myPiece = new Object[1];
        MPI.COMM_WORLD.Scatter(pieces, 0, 1, MPI.OBJECT, myPiece, 0, 1, MPI.OBJECT, ROOT);

        // Step 3: analyse my piece with my thread pool.
        byte[] bytes = (byte[]) myPiece[0];
        Analyzer.Result mine = bytes.length == 0 ? new Analyzer.Result()
                : Analyzer.analyze(lines(bytes), "Imported: " + c.fileName, c.fileName, c.threads,
                        c.keepEvents ? KEEP_EVENTS / c.processes : 0);
        return gather(mine);
    }

    /** Step 4: every rank sends its Result to rank 0. */
    private Analyzer.Result[] gather(Analyzer.Result mine) {
        mine.rank = rank;
        mine.host = me.host;
        Object[] send = {mine};
        Object[] all = new Object[size];
        MPI.COMM_WORLD.Gather(send, 0, 1, MPI.OBJECT, all, 0, 1, MPI.OBJECT, ROOT);
        if (rank != ROOT) return null;
        Analyzer.Result[] results = new Analyzer.Result[size];
        for (int r = 0; r < size; r++) results[r] = (Analyzer.Result) all[r];
        return results;
    }

    /** Cuts a file into {@code n} pieces of about the same size, always cutting right after a line break. */
    static List<byte[]> splitAtLines(byte[] data, int n) {
        List<byte[]> parts = new ArrayList<>();
        int start = 0;
        for (int i = 1; i <= n; i++) {
            int end = i == n ? data.length : (int) ((long) data.length * i / n);
            while (end < data.length && data[end - 1] != '\n') end++;   // move to the end of the line
            end = Math.max(end, start);
            byte[] part = new byte[end - start];
            System.arraycopy(data, start, part, 0, part.length);
            parts.add(part);
            start = end;
        }
        return parts;
    }

    /** Turns a piece of a file (bytes) into a list of text lines; works with Windows (CRLF) and Unix (LF) line ends. */
    private static List<String> lines(byte[] bytes) throws Exception {
        List<String> out = new ArrayList<>();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(new ByteArrayInputStream(bytes), StandardCharsets.UTF_8))) {
            for (String l; (l = r.readLine()) != null; ) out.add(l);
        }
        return out;
    }
}
