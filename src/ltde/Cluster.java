package ltde;

import mpi.MPI;
import mpi.Request;
import mpi.Status;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.IntFunction;

/**
 * ALL the MPI code of the project is in this class.
 * <p>
 * Every computer runs the same program as one or more MPI processes. Rank 0 is the SOC server (it shows the window),
 * the other ranks are agents that wait for orders. At start-up every rank introduces itself (MPI Gather) and learns
 * whether it collects its computer's logs (MPI Scatter). After that every "round" is FAULT TOLERANT and uses
 * point-to-point messages:
 * <pre>
 *   rank 0 (SOC server)                              each taking-part agent
 *   -----------------------------------------------  -------------------------------------------
 *   1. Isend  the Command (with its own piece) --->  Recv the Command
 *   2. do its own part                               3. work in a thread pool (PARALLEL); every 5 s
 *                                                       Send "still alive" (heartbeat, tag ALIVE)
 *   4. Irecv + Test the Results until every agent    5. Send the Result (with the round number)
 *      answered, or one is SILENT for 20 s, or the
 *      round's time limit is reached
 * </pre>
 * An agent that does not answer is marked Slow, then Offline; the round finishes without it instead of hanging
 * the whole SOC (a collective Bcast/Gather would wait forever for a lost computer). File pieces of an agent that
 * did not answer are analysed again by the SOC, so an import is still complete. Late answers of an old round are
 * recognised by their round number and thrown away; an agent that answers again becomes Online again.
 * Pieces of a file are sized by each computer's CPU cores (load balancing).
 * All messages are encrypted and authenticated with the cluster key ({@link Seal}).
 * On rank 0 only one thread (the main thread) ever calls MPI; agents also call MPI from their main thread only.
 */
public class Cluster {
    public static final int ROOT = 0;
    private static final int TAG_CMD = 7101, TAG_RESULT = 7102, TAG_ALIVE = 7103;
    private static final int KEEP_EVENTS = Integer.MAX_VALUE;   // no limit: every parsed log line is sent back
    /** An agent that sent nothing (no result, no heartbeat) for this long during a round is given up for that round. */
    static final long SILENCE_LIMIT_MS = 20_000;
    /** Agents send a heartbeat this often while they work on a long order. */
    static final long HEARTBEAT_MS = 5_000;
    /** An agent stops by itself when the SOC server has not sent anything for this long (the SOC is gone). */
    static final long AGENT_ORPHAN_MS = 30 * 60_000;

    /** Health of one MPI process, as seen by the SOC server. */
    public enum State {
        ONLINE("Online"), SLOW("Slow"), OFFLINE("Offline");
        public final String label;

        State(String label) { this.label = label; }
    }

    public final int rank, size;
    public final DeviceInfo me;
    public DeviceInfo[] devices;                      // rank 0: one entry per rank
    private final Collector collector;
    private final Seal seal;
    /** Custom Sigma rules of the SOC, sent with every order (see Sigma). */
    public volatile Map<String, String> customRules = Map.of();

    // ---- rank 0: the state of every agent
    public final State[] state;
    public final long[] lastSign;                     // last time anything arrived from that rank
    public final long[] lastRoundMs;                  // how long its last answer took
    private final int[] missed;
    private final boolean[] dead;                     // sending to it failed: its process is gone
    private Request[] resultRecv, aliveRecv;
    private Object[][] resultBuf, aliveBuf;
    private final List<Request> sends = new ArrayList<>();
    private int roundNo;
    public volatile long lastRoundEnd = System.currentTimeMillis();

    // ---- agents
    private volatile long lastContact = System.currentTimeMillis();
    /** Test switch (stress test): this rank pretends to hang until this time. */
    volatile long freezeUntil;

    /** Reads this process's rank and the number of processes from MPI, and describes the computer it runs on. */
    public Cluster(Seal seal, boolean simulate) {
        this.seal = seal;
        rank = MPI.COMM_WORLD.Rank();
        size = MPI.COMM_WORLD.Size();
        boolean sim = simulate && rank != ROOT;
        me = sim ? DeviceInfo.simulated(rank) : DeviceInfo.ofThisMachine(rank);
        collector = sim ? new SimCollector(me.host, rank) : Collector.forThisOs();
        state = new State[size];
        java.util.Arrays.fill(state, State.ONLINE);
        lastSign = new long[size];
        java.util.Arrays.fill(lastSign, System.currentTimeMillis());
        lastRoundMs = new long[size];
        missed = new int[size];
        dead = new boolean[size];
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
        if (rank == ROOT) {                           // from now on every answer is received with point-to-point Irecv
            resultRecv = new Request[size];
            aliveRecv = new Request[size];
            resultBuf = new Object[size][];
            aliveBuf = new Object[size][];
            for (int r = 1; r < size; r++) {
                postResultRecv(r);
                postAliveRecv(r);
            }
        }
    }

    // ------------------------------------------------------------------ used by rank 0 (the SOC server)

    /** One live-collection round. Returns one Result per rank. */
    public Analyzer.Result[] collect(boolean[] fromRanks, int threads, long timeoutMs) throws Exception {
        Command c = new Command(Command.Type.COLLECT);
        c.collectFrom = fromRanks;
        c.threads = threads;
        return run(c, usable(fromRanks), null, timeoutMs);
    }

    /**
     * Loads the WHOLE log history of the selected computers. All ranks on a computer share its logs:
     * rank r reads part slice[r] of slices[r] (by record number), each with {@code threads} readers.
     * Only events with newerThan &lt;= time &lt; olderThan are read (ISO UTC times, null = no limit), so the window can
     * show the newest logs first and load older ones in later rounds; {@code raw} = use Windows' fast raw format.
     */
    public Analyzer.Result[] history(int[] slice, int[] slices, int threads, String newerThan, String olderThan, boolean raw) throws Exception {
        Command c = new Command(Command.Type.COLLECT);
        c.history = true;
        c.slice = slice;
        c.slices = slices;
        c.threads = threads;
        c.newerThan = newerThan;
        c.olderThan = olderThan;
        c.raw = raw;
        boolean[] to = new boolean[size];
        for (int r = 0; r < size; r++) to[r] = slices[r] > 0;
        return run(c, usable(to), null, 20 * 60_000L);
    }

    /**
     * One distributed analysis of a file: split between up to {@code processes} working ranks, each using
     * {@code threads} threads. LOAD BALANCING: each rank's piece is proportional to its CPU power (the cores of its
     * computer shared by the ranks on it). FAULT TOLERANCE: pieces of ranks that do not answer are analysed by rank 0.
     */
    public Analyzer.Result[] analyze(byte[] file, String fileName, int processes, int threads, boolean keepEvents) throws Exception {
        List<Integer> workers = new ArrayList<>();
        for (int r = 0; r < size && workers.size() < Math.max(1, processes); r++) {
            if (r == ROOT || (!dead[r] && state[r] != State.OFFLINE)) workers.add(r);
        }
        double[] weights = new double[workers.size()];
        for (int i = 0; i < weights.length; i++) weights[i] = weight(workers.get(i));
        List<byte[]> parts = splitAtLines(file, weights);
        byte[][] pieceOf = new byte[size][];
        boolean[] to = new boolean[size];
        for (int i = 0; i < workers.size(); i++) {
            pieceOf[workers.get(i)] = parts.get(i);
            to[workers.get(i)] = true;
        }
        Command c = new Command(Command.Type.ANALYZE);
        c.processes = workers.size();
        c.threads = threads;
        c.fileName = fileName;
        c.keepEvents = keepEvents;
        long timeout = 60_000L + file.length / 100_000L;          // 1 minute + 10 s per MB
        Analyzer.Result[] results = run(c, to, r -> {
            Command mine = c.copy();
            mine.piece = pieceOf[r];
            return mine;
        }, timeout);
        for (int r : workers) {                                   // fault tolerance: redo the missing pieces here
            if (results[r].missing && pieceOf[r] != null && pieceOf[r].length > 0) {
                Command again = c.copy();
                again.piece = pieceOf[r];
                Analyzer.Result redo = execute(again);
                redo.rank = r;
                redo.host = devices[r].host;
                redo.missing = true;
                redo.rerunBy = devices[ROOT].host + " (rank 0)";
                results[r] = redo;
            }
        }
        return results;
    }

    /** Heartbeat round: every agent answers at once. Brings agents that were Offline back when they answer again. */
    public Analyzer.Result[] ping() throws Exception {
        boolean[] to = new boolean[size];
        for (int r = 1; r < size; r++) to[r] = !dead[r];
        return run(new Command(Command.Type.PING), to, null, 8_000);
    }

    /** A response action (block an address, disable an account, isolate the PC) carried out by one rank. */
    public Analyzer.Result respond(int onRank, String action, String target) throws Exception {
        Command c = new Command(Command.Type.RESPOND);
        c.action = action;
        c.target = target;
        boolean[] to = new boolean[size];
        to[onRank] = true;
        return run(c, to, null, 60_000)[onRank];
    }

    /** Fetches Windows' readable message for events that were loaded in the fast raw format. */
    public Analyzer.Result render(int onRank, String channel, long[] recordIds) throws Exception {
        Command c = new Command(Command.Type.RENDER);
        c.channel = channel;
        c.recordIds = recordIds;
        boolean[] to = new boolean[size];
        to[onRank] = true;
        return run(c, to, null, 30_000)[onRank];
    }

    /** Tells all agents to stop (they also stop by themselves if this message is lost). */
    public void stopAll() {
        for (int r = 1; r < size; r++) if (!dead[r]) send(r, new Command(Command.Type.STOP));
        long until = System.currentTimeMillis() + 2000;           // give the messages a moment to leave
        while (System.currentTimeMillis() < until && !allSent()) sleep(20);
    }

    /** The ranks of the mask that can take part (not lost). Offline ranks only get heartbeats until they answer again. */
    private boolean[] usable(boolean[] mask) {
        boolean[] to = new boolean[size];
        for (int r = 0; r < size; r++) to[r] = mask[r] && (r == ROOT || (!dead[r] && state[r] != State.OFFLINE));
        return to;
    }

    /** CPU power of a rank: its computer's cores shared by the ranks running there. */
    double weight(int r) {
        int onHost = 0;
        for (DeviceInfo d : devices) if (d.host.equals(devices[r].host)) onHost++;
        return Math.max(1.0, devices[r].cores) / Math.max(1, onHost);
    }

    /**
     * One round: sends the order to every rank in {@code to} (each may get its own copy from {@code forRank}), does
     * rank 0's part, then collects the answers until all arrived, one is silent for {@link #SILENCE_LIMIT_MS}, or the
     * time limit is over. Returns one Result per rank; ranks that did not answer get an empty Result with missing = true.
     */
    private Analyzer.Result[] run(Command c, boolean[] to, IntFunction<Command> forRank, long timeoutMs) throws Exception {
        int id = ++roundNo;
        c.round = id;
        c.rules = customRules;
        long start = System.currentTimeMillis();
        Analyzer.Result[] results = new Analyzer.Result[size];
        boolean[] waiting = new boolean[size];
        int left = 0;
        for (int r = 1; r < size; r++) {
            if (!to[r] || dead[r]) continue;
            Command mine = forRank == null ? c : forRank.apply(r);
            mine.round = id;
            mine.rules = customRules;
            if (send(r, mine)) {
                waiting[r] = true;
                left++;
            }
        }
        if (to[ROOT]) {                                           // rank 0's own part, while the agents work
            Command mine = forRank == null ? c : forRank.apply(ROOT);
            Sigma.setCustom(customRules);
            try {
                results[ROOT] = execute(mine);
            } catch (Exception e) {
                results[ROOT] = new Analyzer.Result();
                results[ROOT].error = e.toString();
            }
            results[ROOT].computeMs = Math.max(results[ROOT].computeMs, 1);
        }
        long deadline = start + timeoutMs;
        while (left > 0) {
            boolean progress = false;
            long now = System.currentTimeMillis();
            for (int r = 1; r < size; r++) {
                progress |= drainAlive(r);
                if (!waiting[r]) continue;
                Analyzer.Result res = pollResult(r, id);
                if (res != null) {
                    progress = true;
                    if (res.round == id) {
                        results[r] = res;
                        waiting[r] = false;
                        left--;
                        lastRoundMs[r] = System.currentTimeMillis() - start;
                        missed[r] = 0;
                        state[r] = State.ONLINE;
                    }
                } else if (now - Math.max(lastSign[r], start) > SILENCE_LIMIT_MS || now > deadline) {
                    waiting[r] = false;                           // silent too long: finish the round without it
                    left--;
                    missed[r]++;
                    state[r] = missed[r] >= 2 ? State.OFFLINE : State.SLOW;
                }
            }
            if (!progress && left > 0) sleep(1);
        }
        cleanSends();
        for (int r = 0; r < size; r++) {
            if (results[r] == null) {
                results[r] = new Analyzer.Result();
                results[r].missing = to[r];
            }
            results[r].rank = r;
            if (devices != null) results[r].host = devices[r].host;
        }
        lastRoundEnd = System.currentTimeMillis();
        return results;
    }

    /** Sends an order without waiting (Isend). False if the rank's process is gone. */
    private boolean send(int r, Command c) {
        try {
            sends.add(MPI.COMM_WORLD.Isend(new Object[]{seal.wrap(c)}, 0, 1, MPI.OBJECT, r, TAG_CMD));
            return true;
        } catch (Exception e) {
            dead[r] = true;
            state[r] = State.OFFLINE;
            return false;
        }
    }

    private boolean allSent() {
        cleanSends();
        return sends.isEmpty();
    }

    /** Forgets the sends that are finished. */
    private void cleanSends() {
        sends.removeIf(q -> {
            try {
                return q.Test() != null;
            } catch (Exception e) {
                return true;
            }
        });
    }

    /** If an answer from rank r arrived: reads it and posts the next receive. Late answers of old rounds also count as a sign of life. */
    private Analyzer.Result pollResult(int r, int currentRound) {
        try {
            Status s = resultRecv[r].Test();
            if (s == null) return null;
            Object o = resultBuf[r][0];
            postResultRecv(r);
            lastSign[r] = System.currentTimeMillis();
            Analyzer.Result res;
            try {
                res = (Analyzer.Result) seal.unwrap(o);
            } catch (Exception bad) {
                res = new Analyzer.Result();
                res.round = currentRound;
                res.error = bad.getMessage();
            }
            if (res.round != currentRound && state[r] == State.OFFLINE) state[r] = State.SLOW;   // it is back
            return res;
        } catch (Exception e) {
            dead[r] = true;
            state[r] = State.OFFLINE;
            return null;
        }
    }

    /** Reads every heartbeat that arrived from rank r. True if there was one. */
    private boolean drainAlive(int r) {
        boolean any = false;
        try {
            while (aliveRecv[r] != null && aliveRecv[r].Test() != null) {
                postAliveRecv(r);
                lastSign[r] = System.currentTimeMillis();
                if (state[r] == State.OFFLINE) state[r] = State.SLOW;
                any = true;
            }
        } catch (Exception e) {
            aliveRecv[r] = null;
        }
        return any;
    }

    private void postResultRecv(int r) {
        resultBuf[r] = new Object[1];
        resultRecv[r] = MPI.COMM_WORLD.Irecv(resultBuf[r], 0, 1, MPI.OBJECT, r, TAG_RESULT);
    }

    private void postAliveRecv(int r) {
        aliveBuf[r] = new Object[1];
        aliveRecv[r] = MPI.COMM_WORLD.Irecv(aliveBuf[r], 0, 1, MPI.OBJECT, r, TAG_ALIVE);
    }

    /** True if that rank's process is known to be gone. */
    public boolean isDead(int r) {
        return dead[r];
    }

    // ------------------------------------------------------------------ used by the agents (rank > 0)

    /**
     * Agents wait here for orders until the SOC server sends STOP. Each order is worked on by a helper thread while
     * the main thread sends a heartbeat every few seconds, so the SOC knows the agent is alive during long work.
     * A watchdog stops the agent if the SOC server disappears.
     */
    public void agentLoop() throws Exception {
        Thread watchdog = new Thread(() -> {
            while (true) {
                sleep(10_000);
                if (System.currentTimeMillis() - lastContact > AGENT_ORPHAN_MS) {
                    System.out.println("Rank " + rank + ": the SOC server sent nothing for 30 minutes - stopping.");
                    Runtime.getRuntime().halt(0);
                }
            }
        }, "orphan watchdog");
        watchdog.setDaemon(true);
        watchdog.start();
        ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "order worker");
            t.setDaemon(true);
            return t;
        });
        while (true) {
            Object[] buf = new Object[1];
            MPI.COMM_WORLD.Recv(buf, 0, 1, MPI.OBJECT, ROOT, TAG_CMD);
            lastContact = System.currentTimeMillis();
            Command c;
            try {
                c = (Command) seal.unwrap(buf[0]);
            } catch (Exception bad) {
                Analyzer.Result err = new Analyzer.Result();
                err.error = "Rank " + rank + " on " + me.host + ": " + bad.getMessage();
                reply(err, -1);
                continue;
            }
            if (c.type == Command.Type.STOP) return;
            Future<Analyzer.Result> job = worker.submit(() -> {
                Sigma.setCustom(c.rules);
                return execute(c);
            });
            Analyzer.Result res;
            while (true) {
                try {
                    res = job.get(HEARTBEAT_MS, TimeUnit.MILLISECONDS);
                    break;
                } catch (TimeoutException stillWorking) {
                    MPI.COMM_WORLD.Send(new Object[]{seal.wrap(c.round)}, 0, 1, MPI.OBJECT, ROOT, TAG_ALIVE);
                } catch (java.util.concurrent.ExecutionException failed) {
                    res = new Analyzer.Result();
                    res.error = me.host + ": " + failed.getCause();
                    break;
                }
            }
            reply(res, c.round);
        }
    }

    private void reply(Analyzer.Result res, int round) throws Exception {
        res.round = round;
        res.rank = rank;
        res.host = me.host;
        MPI.COMM_WORLD.Send(new Object[]{seal.wrap(res)}, 0, 1, MPI.OBJECT, ROOT, TAG_RESULT);
    }

    // ------------------------------------------------------------------ the work (run by EVERY rank)

    /** Carries out one order on this rank and returns its Result. */
    Analyzer.Result execute(Command c) throws Exception {
        long wait = freezeUntil - System.currentTimeMillis();
        if (wait > 0) Thread.sleep(wait);                         // stress-test switch: pretend to hang
        return switch (c.type) {
            case COLLECT -> collectWork(c);
            case ANALYZE -> analyzeWork(c);
            case RESPOND -> {
                Analyzer.Result r = new Analyzer.Result();
                r.reply = Responder.run(c.action, c.target, me, collector instanceof SimCollector);
                yield r;
            }
            case RENDER -> {
                Analyzer.Result r = new Analyzer.Result();
                r.rendered = collector.render(c.channel, c.recordIds);
                yield r;
            }
            default -> new Analyzer.Result();                     // PING
        };
    }

    /** COLLECT: if this rank was chosen it reads logs (its slice of the whole history, or only new records) and analyses them with the thread pool. */
    private Analyzer.Result collectWork(Command c) throws Exception {
        Analyzer.Result mine = new Analyzer.Result();
        List<Collector.Batch> batches = null;
        long start = System.currentTimeMillis();
        if (c.history && c.slices[rank] > 0) {
            batches = collector.history(c.slice[rank], c.slices[rank], c.threads, me.collector, c.newerThan, c.olderThan, c.raw);
        } else if (!c.history && c.collectFrom[rank]) {
            batches = collector.collectNew(c.threads);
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
        return mine;
    }

    /** ANALYZE: analyse my piece of the file with my thread pool. */
    private Analyzer.Result analyzeWork(Command c) throws Exception {
        byte[] bytes = c.piece == null ? new byte[0] : c.piece;
        if (bytes.length == 0) return new Analyzer.Result();
        return Analyzer.analyze(lines(bytes), "Imported: " + c.fileName, c.fileName, c.threads,
                c.keepEvents ? KEEP_EVENTS / Math.max(1, c.processes) : 0);
    }

    /** Cuts a file into {@code n} pieces of about the same size, always cutting right after a line break. */
    static List<byte[]> splitAtLines(byte[] data, int n) {
        double[] w = new double[n];
        java.util.Arrays.fill(w, 1);
        return splitAtLines(data, w);
    }

    /** Cuts a file into pieces proportional to the weights (e.g. CPU cores), always cutting right after a line break. */
    static List<byte[]> splitAtLines(byte[] data, double[] weights) {
        List<byte[]> parts = new ArrayList<>();
        double total = 0;
        for (double w : weights) total += w;
        int start = 0;
        double acc = 0;
        for (int i = 0; i < weights.length; i++) {
            acc += weights[i];
            int end = i == weights.length - 1 ? data.length : (int) Math.round(data.length * (acc / total));
            end = Math.max(end, start);
            while (end < data.length && end > 0 && data[end - 1] != '\n') end++;   // move to the end of the line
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

    static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException ignored) { }
    }
}
