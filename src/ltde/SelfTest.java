package ltde;

import java.util.Map;
import java.util.TreeMap;

/**
 * Headless test of a running cluster (rank 0, started with -Dltde.selftest=true instead of opening the window):
 * loads the history of every device, runs live rounds for a while (so failures injected with --chaos show up as
 * Slow / Offline / back Online), analyses a generated file with load balancing, and prints timings. Used for the
 * 100-device stress test; the numbers go to the launcher's output.
 */
final class SelfTest {
    private SelfTest() {}

    static void run(Cluster c, long seconds) throws Exception {
        Store store = new Store();
        store.setDevices(c.devices);
        long t0 = System.currentTimeMillis();
        boolean[] all = new boolean[c.size];
        java.util.Arrays.fill(all, true);
        int[][] s = store.historySlices(c.devices, all);
        String day = java.time.Instant.now().minusSeconds(86_400).toString();
        Analyzer.Result[] h1 = c.history(s[0], s[1], 2, day, null, false);
        long t1 = System.currentTimeMillis();
        Analyzer.Result[] h2 = c.history(s[0], s[1], 2, null, day, true);
        long t2 = System.currentTimeMillis();
        store.add(h1, null, false);
        store.add(h2, null, true);
        int answered = 0;
        for (Analyzer.Result r : h2) if (!r.missing) answered++;
        say(String.format("history: last 24 h in %d ms, older (raw) in %d ms; %d of %d processes answered; %,d events, %d alerts",
                t1 - t0, t2 - t1, answered, c.size, store.totalEvents(), store.totalAlerts()));
        Map<String, Integer> byTitle = new TreeMap<>();
        for (Alert a : store.allAlerts()) byTitle.merge(a.title, 1, Integer::sum);
        byTitle.forEach((k, v) -> say("   " + v + " x " + k));

        long end = System.currentTimeMillis() + seconds * 1000;
        int round = 0;
        while (System.currentTimeMillis() < end) {
            long r0 = System.currentTimeMillis();
            Analyzer.Result[] res = c.collect(store.collectMask(c.devices), 2, 30_000);
            long ms = System.currentTimeMillis() - r0;
            store.add(res, null);
            store.updateHealth(c);
            int on = 0, slow = 0, off = 0, missing = 0;
            long lines = 0;
            for (int r = 1; r < c.size; r++) {
                switch (c.state[r]) {
                    case ONLINE -> on++;
                    case SLOW -> slow++;
                    default -> off++;
                }
            }
            for (Analyzer.Result r : res) {
                lines += r.lines;
                if (r.missing) missing++;
            }
            say(String.format("live round %d: %d ms, %,d new lines, no answer from %d | agents online %d, slow %d, offline %d",
                    ++round, ms, lines, missing, on, slow, off));
            long pause = 5000 - (System.currentTimeMillis() - r0);
            if (pause > 0) {
                Thread.sleep(Math.min(pause, 2000));
                c.ping();                                         // heartbeat between rounds, like the window does
                Thread.sleep(Math.max(0, 5000 - (System.currentTimeMillis() - r0)));
            }
        }

        // load-balanced analysis of a generated file (all processes, weighted by cores)
        StringBuilder sb = new StringBuilder();
        String[] sample = {
                "203.0.113.9 - - [08/Dec/2026:10:00:00 +0000] \"GET /index.php?id=1%27%20OR%20%271%27=%271 HTTP/1.1\" 200 512 \"-\" \"sqlmap/1.7\"",
                "Dec  8 10:00:01 web01 sshd[812]: Failed password for root from 198.51.100.4 port 4022 ssh2",
                "Dec  8 10:00:02 web01 CRON[100]: (root) CMD (run-parts /etc/cron.hourly)",
                "203.0.113.10 - - [08/Dec/2026:10:00:03 +0000] \"GET /static/app.js HTTP/1.1\" 200 9000 \"-\" \"Mozilla/5.0\""};
        for (int i = 0; i < 400_000; i++) sb.append(sample[i % sample.length]).append('\n');
        byte[] file = sb.toString().getBytes();
        long a0 = System.currentTimeMillis();
        Analyzer.Result[] ar = c.analyze(file, "stress.log", c.size, 2, false);
        long ams = System.currentTimeMillis() - a0;
        long lines = 0;
        int redone = 0;
        for (Analyzer.Result r : ar) {
            lines += r.lines;
            if (r.rerunBy != null) redone++;
        }
        say(String.format("analysis of %.1f MB: %,d lines (expected 400,000) in %d ms over %d processes; %d piece(s) re-run by the SOC",
                file.length / 1e6, lines, ams, c.size, redone));
        StringBuilder w = new StringBuilder("weights (cores/rank) of the first ranks:");
        for (int r = 0; r < Math.min(8, c.size); r++) w.append(String.format(" r%d=%.1f/%,d lines", r, c.weight(r), ar[r].lines));
        say(w.toString());
        say("SELFTEST DONE");
    }

    private static void say(String s) {
        System.out.println("[selftest] " + s);
        System.out.flush();
    }
}
