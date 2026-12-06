package ltde;

import mpi.MPI;

import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;

/**
 * Start of the program. Every computer in the MPI job runs this same main().
 * <pre>
 *   rank 0      = SOC server: opens the window and sends orders
 *   other ranks = agents: collect their computer's logs and analyse file pieces when asked
 * </pre>
 * Single machine:  mpjrun -np 4 -dev multicore -cp LTDE.jar ltde.Main
 * Many machines:   mpjrun -np 3 -dev niodev -machinesfile machines.txt -cp LTDE.jar ltde.Main
 */
public class Main {
    /** Program start for EVERY MPI process: start MPI, introduce the ranks to each other, then rank 0 opens the window and runs the MPI job queue while all other ranks wait for orders. */
    public static void main(String[] args) throws Exception {
        MPI.Init(args);
        Cluster cluster = new Cluster();
        cluster.introduce();                       // every rank tells rank 0 who it is

        if (cluster.rank == Cluster.ROOT) {
            // On rank 0 ONLY this main thread talks to MPI. The window puts jobs in this queue.
            BlockingQueue<Runnable> mpiJobs = new LinkedBlockingQueue<>();
            SocWindow.open(cluster, mpiJobs::add);
            while (true) {
                Runnable job = mpiJobs.take();
                if (job == SocWindow.SHUTDOWN) break;
                job.run();
            }
            cluster.stopAll();                     // tell every agent to stop
            MPI.Finalize();
            System.exit(0);
        } else {
            cluster.agentLoop();                   // wait for orders until STOP
            MPI.Finalize();
        }
    }
}
