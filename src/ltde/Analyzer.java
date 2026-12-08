package ltde;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * PARALLEL part (inside one MPI process): analyses a list of log lines with a pool of threads.
 *
 * The lines are cut into pieces. Each thread takes a piece, parses and checks every line, and writes
 * into its OWN {@link Result} (no shared variables, so no locks and no race conditions).
 * When all threads are done, the small results are merged into one.
 */
public final class Analyzer {
    private Analyzer() {}

    /** What one thread / one MPI process found. Serializable so it can be sent with MPI Gather. */
    public static class Result implements Serializable {
        private static final long serialVersionUID = 2L;

        public int rank;
        public String host = "";
        public long lines;                                   // lines read
        public final long[] levels = new long[LogEvent.Level.values().length];
        public final List<LogEvent> events = new ArrayList<>();   // kept for display (may be capped)
        public final List<Alert> alerts = new ArrayList<>();
        public final Map<String, Integer> failedLogins = new HashMap<>();   // attacker -> count
        public final Map<String, String> failedOn = new HashMap<>();        // attacker -> device
        public final List<String> notes = new ArrayList<>();
        public final List<String> sources = new ArrayList<>();               // log sources this device reads
        public long computeMs;                               // time this process spent working
        public int threads;
        public int round;                                    // the round this answers (see Command.round)
        public String error;                                 // what went wrong on that computer (null = fine)
        public String reply;                                 // RESPOND: what the response action did
        public Map<Long, String> rendered;                   // RENDER: record number -> readable message
        public boolean missing;                              // set by rank 0: this process did not answer in time
        public String rerunBy;                               // set by rank 0: its piece was analysed by another process instead

        /** Adds another result into this one (the "reduce" step). */
        public void merge(Result o) {
            lines += o.lines;
            for (int i = 0; i < levels.length; i++) levels[i] += o.levels[i];
            events.addAll(o.events);
            alerts.addAll(o.alerts);
            o.failedLogins.forEach((k, v) -> failedLogins.merge(k, v, Integer::sum));
            failedOn.putAll(o.failedOn);
            notes.addAll(o.notes);
        }
    }

    /**
     * Analyses {@code lines} with {@code threads} threads.
     *
     * @param maxEvents how many parsed events to keep for the Logs table (counting is always exact)
     */
    public static Result analyze(List<String> lines, String device, String source, int threads, int maxEvents) throws Exception {
        long start = System.currentTimeMillis();
        threads = Math.max(1, threads);
        int pieces = Math.min(lines.size(), threads * 4);    // a few pieces per thread so fast threads take more
        Result total = new Result();
        total.threads = threads;
        if (pieces == 0) return total;

        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Future<Result>> parts = new ArrayList<>();
            int keepPerPiece = maxEvents == 0 ? 0 : Math.max(1, maxEvents / pieces);
            for (int p = 0; p < pieces; p++) {
                List<String> piece = lines.subList(p * lines.size() / pieces, (p + 1) * lines.size() / pieces);
                parts.add(pool.submit(() -> analyzePiece(piece, device, source, keepPerPiece)));
            }
            for (Future<Result> f : parts) total.merge(f.get());   // get() waits for that thread to finish
        } finally {
            pool.shutdown();
        }
        total.threads = threads;
        total.computeMs = System.currentTimeMillis() - start;
        return total;
    }

    /** The work of one thread. */
    private static Result analyzePiece(List<String> piece, String device, String source, int keep) {
        Result r = new Result();
        for (String line : piece) {
            LogEvent e = Parser.parse(line, device, source);
            if (e == null) continue;
            r.lines++;
            r.levels[e.level.ordinal()]++;
            if (r.events.size() < keep) r.events.add(e);
            Detector.check(e, r.alerts);
            Sigma.check(e, line, r.alerts);
            if (Detector.isFailedLogin(e)) {
                String who = Detector.attacker(e);
                r.failedLogins.merge(who, 1, Integer::sum);
                r.failedOn.put(who, e.device);
            }
        }
        return r;
    }
}
