package ltde;

import mpi.MPI;

import java.nio.file.Path;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Start of the program. Every computer in the MPI job runs this same main().
 * <pre>
 *   rank 0      = SOC server: opens the window and sends orders
 *   other ranks = agents: collect their computer's logs and analyse file pieces when asked
 * </pre>
 * Our own arguments (after MPJ's): --soc=IP (SOC address), --auth=TOKEN (checked by the agent's Guard, ignored here),
 * --simulate (stress test: agents pretend to be separate computers), --chaos (stress test: two agents fail on purpose).
 */
public class Main {
    /** Exit code that asks the launcher to start the cluster again (Restart cluster button). */
    public static final int EXIT_RESTART = 75;
    /** Rank 0 prints this before it exits, so the launcher can clean up an agent that hangs. */
    public static final String EXIT_MARK = "LTDE_EXIT";

    public static void main(String[] args) throws Exception {
        // If the job never comes together (a computer could not join), MPJ would leave this process waiting forever,
        // also on agent computers the SOC cannot clean up. So every process gives up by itself after a while.
        AtomicBoolean joined = new AtomicBoolean();
        long joinLimit = Long.getLong("ltde.joinSeconds", 180) * 1000;
        Thread giveUp = new Thread(() -> {
            Cluster.sleep(joinLimit);
            if (!joined.get()) {
                System.out.println("Not every MPI process joined in time - this process stops.");
                Runtime.getRuntime().halt(1);
            }
        });
        giveUp.setDaemon(true);
        giveUp.start();

        boolean simulate = false, chaos = false;
        for (String a : args) {
            if (a.equals("--simulate")) simulate = true;
            if (a.equals("--chaos")) chaos = true;
            if (a.startsWith("--soc=")) Responder.socIp = a.substring(6);
        }
        boolean network = args.length >= 3 && "niodev".equals(args[2]);
        // messages are encrypted only between computers; "This computer only" never leaves the PC
        Seal seal = network ? Seal.load(Path.of("cluster.key")) : Seal.OFF;

        MPI.Init(fixNiodevStart(args));
        Cluster cluster = new Cluster(seal, simulate);
        cluster.introduce();                       // every rank tells rank 0 who it is
        joined.set(true);
        if (Responder.socIp == null && cluster.rank == Cluster.ROOT) Responder.socIp = cluster.me.ip;

        if (cluster.rank == Cluster.ROOT) {
            System.out.println(MpiSetup.READY + " " + cluster.size + (seal.on() ? " encrypted " + seal.fingerprint : ""));
            System.out.flush();
            String self = System.getProperty("ltde.selftest");
            if (self != null) {                    // headless measurement run (stress test without a window)
                try {
                    SelfTest.run(cluster, Long.parseLong(self));
                } catch (Throwable t) {
                    System.out.println("[selftest] FAILED: " + t);
                    t.printStackTrace(System.out);
                }
                cluster.stopAll();
                finish(0);
            }
            // On rank 0 ONLY this main thread talks to MPI. The window puts jobs in this queue.
            BlockingQueue<Runnable> mpiJobs = new LinkedBlockingQueue<>();
            SocWindow.open(cluster, mpiJobs::add);
            while (true) {
                Runnable job = mpiJobs.take();
                if (job == SocWindow.SHUTDOWN || job == SocWindow.RESTART) {
                    cluster.stopAll();             // tell every agent to stop
                    finish(job == SocWindow.RESTART ? EXIT_RESTART : 0);
                }
                try {
                    job.run();
                } catch (Throwable t) {
                    System.out.println("MPI job failed: " + t);
                }
            }
        } else {
            if (chaos) chaos(cluster);
            cluster.agentLoop();                   // wait for orders until STOP
            finish(0);
        }
    }

    /** MPI.Finalize can wait for computers that are gone, so it gets a few seconds; then the process ends anyway. */
    private static void finish(int code) {
        Thread f = new Thread(() -> {
            try {
                MPI.Finalize();
            } catch (Throwable ignored) { }
        });
        f.setDaemon(true);
        f.start();
        try {
            f.join(5000);
        } catch (InterruptedException ignored) { }
        System.out.println(EXIT_MARK + " " + code);
        System.out.flush();
        Runtime.getRuntime().halt(code);
    }

    /**
     * Stress test with --chaos: the last rank "crashes" 90 s after the start (its process ends without saying goodbye),
     * and the rank before it "hangs" for 60 s from second 60 on, then works again - so the Devices tab shows Slow,
     * Offline and back Online, and the SOC keeps working.
     */
    private static void chaos(Cluster c) {
        if (c.size < 4) return;
        if (c.rank == c.size - 1) {
            Thread t = new Thread(() -> {
                Cluster.sleep(90_000);
                System.out.println("[chaos] rank " + c.rank + " crashes now");
                Runtime.getRuntime().halt(3);
            });
            t.setDaemon(true);
            t.start();
        } else if (c.rank == c.size - 2) {
            c.freezeUntil = 0;
            Thread t = new Thread(() -> {
                Cluster.sleep(60_000);
                System.out.println("[chaos] rank " + c.rank + " hangs for 60 s");
                c.freezeUntil = System.currentTimeMillis() + 60_000;
            });
            t.setDaemon(true);
            t.start();
        }
    }

    /**
     * Two fixes for MPJ Express's network device (niodev), applied before MPI.Init. MPJ gives every process
     * args = {rank, "...;#Server Name;&lt;host&gt;;#Server Port;40002", "niodev", our own args...}; each process connects
     * to that host and port once to learn where the other processes are.
     * <ol>
     *   <li>MPJ uses the SOC computer's NAME. On another subnet, or with an old DNS entry, the name does not resolve
     *       or points to the wrong machine ("Connection refused"). The Launcher passes the SOC computer's IP as
     *       {@code --soc=<ip>}, and we use that instead.</li>
     *   <li>The starter opens its port only after it has sent the job to EVERY computer, but a daemon starts its
     *       process at once, so the first process can knock before the port is open. A short wait fixes that race.</li>
     * </ol>
     */
    static String[] fixNiodevStart(String[] args) {
        if (args.length < 3 || !"niodev".equals(args[2])) return args;
        for (int i = 3; i < args.length; i++) {
            if (args[i].startsWith("--soc=") && args[i].length() > 6) {
                args[1] = args[1].replaceFirst("#Server Name;[^;]*", "#Server Name;" + args[i].substring(6));
            }
        }
        Cluster.sleep(2000);
        return args;
    }
}
