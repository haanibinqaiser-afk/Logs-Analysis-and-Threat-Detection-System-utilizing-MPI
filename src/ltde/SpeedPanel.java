package ltde;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.SpinnerNumberModel;
import javax.swing.UIManager;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridLayout;
import java.awt.RenderingHints;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.TreeSet;
import java.util.stream.Stream;

/**
 * Tab 5: the speed test - the proof that splitting the work makes LTDE faster.
 * One big log file is split between MPI processes (Scatter), every process uses a thread pool,
 * and the results come back (Gather).
 * <ul>
 *   <li><b>Full speed test</b>: every combination of processes and threads, compared with 1 x 1.</li>
 *   <li><b>Compare A vs B</b>: two settings you choose, 3 runs each (alternating), the median counts.</li>
 *   <li><b>Saved results</b>: every test is saved in timing_logs and can be opened again later.</li>
 * </ul>
 */
class SpeedPanel extends JPanel {
    private static final int REPEAT = 150;       // the real sample is repeated this many times (~32 MB)
    private static final int COMPARE_RUNS = 3;   // runs per setting in a comparison
    private static final String[] COLUMNS = {"Setting", "MPI processes", "Threads each", "Workers", "Time (ms)",
            "Communication (ms)", "Speed-up", "Efficiency", "Same result?"};
    private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss");

    private final SocWindow window;
    private Path file;                            // null = use the built-in test file
    private final JLabel fileLabel = new JLabel();
    private final JButton fullButton = new JButton("Run full speed test");
    private final JButton compareButton = new JButton("Compare");
    private final JSpinner aProcesses, aThreads, bProcesses, bThreads;
    private final JComboBox<Saved> savedBox = new JComboBox<>();
    private final JProgressBar progress = new JProgressBar();
    private final DefaultTableModel table = new DefaultTableModel(COLUMNS, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };
    private final JLabel summary = new JLabel(" ");
    private final Chart chart = new Chart();
    private final List<Bar> bars = new ArrayList<>();
    private boolean wasLive, loadingSaved;

    /** One bar of the chart. */
    private record Bar(String label, double speedup, double ideal) {}

    /** One saved result file (shown in the "Saved results" list). */
    private record Saved(Path path, String text) {
        @Override public String toString() { return text; }
    }

    /** One run to do: p processes x t threads; tag is "A", "B", "" (full test) or "warm-up". */
    private record Job(int p, int t, String tag) {}

    /** What one run measured. */
    private record Run(Job job, long ms, long communicationMs, String result) {}

    /** Builds the tab: explanation box, full-test and compare controls, saved results, table and chart. Shows the last saved result straight away. */
    SpeedPanel(SocWindow window) {
        super(new BorderLayout(10, 10));
        this.window = window;
        setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));
        int n = window.cluster.size, t = window.defaultThreads();
        aProcesses = new JSpinner(new SpinnerNumberModel(1, 1, n, 1));
        aThreads = new JSpinner(new SpinnerNumberModel(1, 1, 64, 1));
        bProcesses = new JSpinner(new SpinnerNumberModel(n, 1, n, 1));
        bThreads = new JSpinner(new SpinnerNumberModel(t, 1, 64, 1));

        JLabel why = new JLabel("<html><b style='font-size:13px'>What is this tab for?</b><br>"
                + "It shows how much faster LTDE analyses logs when the work is shared. LTDE takes one big log file and "
                + "<b>splits it between the MPI processes</b> (MPI Scatter). Each process analyses its part with a <b>pool of threads</b>, "
                + "and the results go back to the SOC server (MPI Gather). Run the <b>full test</b> (every combination compared with "
                + "1 process &times; 1 thread) or <b>compare two settings</b> you choose. Every result is saved and can be opened again.</html>");
        why.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(new Color(37, 99, 235, 120)),
                BorderFactory.createEmptyBorder(10, 12, 10, 12)));

        fullButton.setName("tut.speedrun");
        fullButton.setFont(fullButton.getFont().deriveFont(java.awt.Font.BOLD, 13f));
        fullButton.addActionListener(e -> runFullTest());
        compareButton.setFont(compareButton.getFont().deriveFont(java.awt.Font.BOLD, 13f));
        compareButton.addActionListener(e -> runCompare());
        JButton choose = new JButton("Use my own file...");
        choose.addActionListener(e -> chooseFile());
        JButton builtIn = new JButton("Built-in file");
        builtIn.addActionListener(e -> { file = null; showFile(); });
        JButton open = new JButton("Open");
        open.addActionListener(e -> { if (savedBox.getSelectedItem() instanceof Saved s) load(s.path()); });
        progress.setStringPainted(true);
        progress.setString("ready");
        progress.setPreferredSize(new Dimension(230, 26));

        JPanel row1 = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        row1.add(fullButton);
        row1.add(new JLabel("   Test file:"));
        row1.add(fileLabel);
        row1.add(choose);
        row1.add(builtIn);
        JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        row2.add(new JLabel("Compare  A:"));
        row2.add(aProcesses);
        row2.add(new JLabel("processes x"));
        row2.add(aThreads);
        row2.add(new JLabel("threads    with   B:"));
        row2.add(bProcesses);
        row2.add(new JLabel("processes x"));
        row2.add(bThreads);
        row2.add(new JLabel("threads  "));
        row2.add(compareButton);
        row2.add(progress);
        JPanel row3 = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        row3.add(new JLabel("Saved results:"));
        row3.add(savedBox);
        row3.add(open);
        showFile();

        JPanel controls = new JPanel(new GridLayout(3, 1, 0, 6));
        controls.add(row1);
        controls.add(row2);
        controls.add(row3);
        JPanel top = new JPanel(new BorderLayout(0, 10));
        top.add(why, BorderLayout.NORTH);
        top.add(controls, BorderLayout.SOUTH);

        JTable results = new JTable(table);
        results.setRowHeight(24);
        JPanel bottom = new JPanel(new BorderLayout(0, 6));
        bottom.add(summary, BorderLayout.NORTH);
        bottom.add(chart, BorderLayout.CENTER);
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(results), bottom);
        split.setResizeWeight(0.45);
        add(top, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);

        refreshSaved();
        if (savedBox.getItemCount() > 0) load(((Saved) savedBox.getItemAt(0)).path());   // show the last result again
    }

    // ------------------------------------------------------------------ test file

    /** Shows which test file will be used. */
    private void showFile() {
        fileLabel.setText(file == null ? "real SSH server logs (LogHub) x " + REPEAT + " (~32 MB, built in)" : file.getFileName().toString());
    }

    /** Lets the user pick their own log file for the tests. */
    private void chooseFile() {
        JFileChooser fc = new JFileChooser(new File("."));
        if (fc.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            file = fc.getSelectedFile().toPath();
            showFile();
        }
    }

    /** The built-in test file: the real LogHub sample repeated (made once, then reused). */
    private byte[] testData() {
        try {
            Path f = file;
            if (f == null) {
                f = Path.of("real_samples", "loghub_openssh_server_x" + REPEAT + ".log");
                if (!Files.exists(f)) ExportImport.biggerCopy(Path.of("real_samples", "loghub_openssh_server.log"), REPEAT);
            }
            return ExportImport.read(f);
        } catch (Exception ex) {
            summary.setText("Could not read the test file: " + ex.getMessage());
            return null;
        }
    }

    // ------------------------------------------------------------------ full test

    /** Full test: a warm-up run, then 1 x 1, then every combination of processes (1..N) and thread counts (1, 2, 4 ...). */
    private void runFullTest() {
        byte[] data = testData();
        if (data == null) return;
        int maxThreads = window.defaultThreads();
        TreeSet<Integer> threadCounts = new TreeSet<>();
        for (int t = 1; t <= maxThreads; t *= 2) threadCounts.add(t);
        threadCounts.add(maxThreads);
        List<Job> jobs = new ArrayList<>();
        jobs.add(new Job(window.cluster.size, maxThreads, "warm-up"));
        jobs.add(new Job(1, 1, ""));
        TreeSet<Integer> processCounts = new TreeSet<>();          // every count up to 16, then doubling (a 100-process stress cluster)
        for (int p = 1; p <= window.cluster.size; p = p < 16 ? p + 1 : p * 2) processCounts.add(p);
        processCounts.add(window.cluster.size);
        for (int p : processCounts) {
            for (int t : threadCounts) if (!(p == 1 && t == 1)) jobs.add(new Job(p, t, ""));
        }
        clearResults();
        runJobs(data, jobs, new ArrayList<>(), this::showFullTest);
    }

    /** Shows the full-test table, the best speed-up and the Amdahl fit (serial fraction f), and saves the result. */
    private void showFullTest(List<Run> runs) {
        Run base = runs.get(0);                                    // 1 x 1
        for (Run r : runs) addRow(r, base.ms(), base.result(), 1);
        double best = 0, num = 0, den = 0;
        String bestSetting = "";
        for (Run r : runs) {
            double s = (double) base.ms() / Math.max(1, r.ms()), w = r.job().p() * r.job().t();
            if (s > best) { best = s; bestSetting = r.job().p() + " processes x " + r.job().t() + " threads"; }
            if (w > 1) {                                           // Amdahl: 1/S - 1/W = f (1 - 1/W), least squares
                double x = 1 - 1 / w, y = 1 / s - 1 / w;
                num += x * y;
                den += x * x;
            }
        }
        double f = den == 0 ? 0 : Math.max(0, Math.min(1, num / den));
        String name = save("speedtest_" + LocalDateTime.now().format(STAMP) + ".csv");
        summary.setText(String.format(Locale.ROOT, "<html><b>Full test: up to %.2fx faster</b> (%s) than 1 process x 1 thread, with the same "
                        + "findings. Amdahl's law fitted to these runs: serial part f = %.3f, so the speed-up cannot pass about %.1fx "
                        + "on this setup. Saved as %s</html>", best, bestSetting, f, f > 0 ? 1 / f : 99.0, name));
    }

    // ------------------------------------------------------------------ compare A vs B

    /** Compare: a warm-up run, then settings A and B three times each, alternating (A, B, A, B, A, B). */
    private void runCompare() {
        byte[] data = testData();
        if (data == null) return;
        Job a = new Job((Integer) aProcesses.getValue(), (Integer) aThreads.getValue(), "A");
        Job b = new Job((Integer) bProcesses.getValue(), (Integer) bThreads.getValue(), "B");
        List<Job> jobs = new ArrayList<>();
        jobs.add(new Job(Math.max(a.p(), b.p()), Math.max(a.t(), b.t()), "warm-up"));
        for (int i = 0; i < COMPARE_RUNS; i++) {                   // alternate A, B, A, B ... so both see the same conditions
            jobs.add(a);
            jobs.add(b);
        }
        clearResults();
        runJobs(data, jobs, new ArrayList<>(), runs -> showCompare(a, b, runs));
    }

    /** Shows the comparison (median time of A and of B, how many times faster or slower B is) and saves the result. */
    private void showCompare(Job a, Job b, List<Run> runs) {
        Run ra = median(runs, "A"), rb = median(runs, "B");
        addRow(ra, ra.ms(), ra.result(), a.p() * a.t());
        addRow(rb, ra.ms(), ra.result(), a.p() * a.t());
        double ratio = (double) ra.ms() / Math.max(1, rb.ms());
        String verdict = ratio >= 1 ? String.format(Locale.ROOT, "B is <b>%.2fx faster</b> than A", ratio)
                : String.format(Locale.ROOT, "B is <b>%.2fx slower</b> than A", 1 / ratio);
        String name = save("compare_" + a.p() + "x" + a.t() + "_vs_" + b.p() + "x" + b.t() + "_" + LocalDateTime.now().format(STAMP) + ".csv");
        summary.setText(String.format(Locale.ROOT, "<html>A = %d process(es) x %d thread(s): <b>%,d ms</b> &nbsp;&nbsp; B = %d process(es) x %d thread(s): "
                        + "<b>%,d ms</b> (median of %d runs each).<br>%s. Same findings: %s. Saved as %s</html>",
                a.p(), a.t(), ra.ms(), b.p(), b.t(), rb.ms(), COMPARE_RUNS, verdict, ra.result().equals(rb.result()) ? "yes" : "NO", name));
    }

    /** The middle run (median) of one setting; one unusually fast or slow run cannot change it. */
    private static Run median(List<Run> runs, String tag) {
        List<Run> mine = new ArrayList<>(runs.stream().filter(r -> r.job().tag().equals(tag)).toList());
        mine.sort((x, y) -> Long.compare(x.ms(), y.ms()));
        return mine.get(mine.size() / 2);
    }

    // ------------------------------------------------------------------ running jobs one after another

    /** Runs the jobs one after another through SocWindow.analyze (each job is one MPI round); pauses live monitoring during the test and restores it at the end. */
    private void runJobs(byte[] data, List<Job> jobs, List<Run> done, java.util.function.Consumer<List<Run>> finished) {
        if (done.isEmpty() && progress.getValue() == 0) {          // first call: pause live, lock the buttons
            wasLive = window.isLive();
            window.setLive(false);
            fullButton.setEnabled(false);
            compareButton.setEnabled(false);
            progress.setMaximum(jobs.size());
        }
        int i = progress.getValue();
        if (i >= jobs.size()) {
            progress.setValue(0);
            progress.setString("finished");
            fullButton.setEnabled(true);
            compareButton.setEnabled(true);
            window.setLive(wasLive);
            finished.accept(done);
            return;
        }
        Job job = jobs.get(i);
        progress.setString(job.tag().equals("warm-up") ? "warming up..." : "run " + i + " of " + (jobs.size() - 1)
                + ": " + (job.tag().isEmpty() ? "" : job.tag() + " = ") + job.p() + " x " + job.t());
        long[] wall = new long[1];
        window.analyze(data, "speedtest", job.p(), job.t(), false, results -> {
            long slowest = 0;
            for (Analyzer.Result r : results) slowest = Math.max(slowest, r.computeMs);
            if (!job.tag().equals("warm-up")) done.add(new Run(job, wall[0], Math.max(0, wall[0] - slowest), fingerprint(results)));
            progress.setValue(i + 1);
            runJobs(data, jobs, done, finished);
        }, ms -> wall[0] = ms);
    }

    // ------------------------------------------------------------------ table, chart, saving and loading

    /** Empties the table and the chart before a new test. */
    private void clearResults() {
        table.setRowCount(0);
        bars.clear();
        chart.repaint();
        summary.setText("Running... live monitoring is paused until the test ends.");
    }

    /** Adds one row; speed-up is relative to {@code baseMs} (the 1x1 run, or setting A). */
    private void addRow(Run r, long baseMs, String baseResult, int baseWorkers) {
        int workers = r.job().p() * r.job().t();
        double speedup = (double) baseMs / Math.max(1, r.ms());
        double ideal = (double) workers / baseWorkers;
        table.addRow(new Object[]{r.job().tag().isEmpty() ? "-" : r.job().tag(), r.job().p(), r.job().t(), workers, r.ms(), r.communicationMs(),
                String.format(Locale.ROOT, "%.2fx", speedup), String.format(Locale.ROOT, "%.0f%%", 100 * speedup / ideal),
                r.result().equals(baseResult) ? "yes" : "NO"});
        bars.add(new Bar((r.job().tag().isEmpty() ? "" : r.job().tag() + " ") + r.job().p() + "x" + r.job().t(), speedup, ideal));
        chart.repaint();
    }

    /** Writes the table to timing_logs and returns the file name. */
    private String save(String name) {
        StringBuilder csv = new StringBuilder();
        for (int r = 0; r < table.getRowCount(); r++) {
            List<String> cells = new ArrayList<>();
            for (int c = 0; c < table.getColumnCount(); c++) cells.add(String.valueOf(table.getValueAt(r, c)));
            csv.append(String.join(",", cells)).append('\n');
        }
        SocWindow.TimingLog.append(name, "setting,processes,threads,workers,time_ms,communication_ms,speedup,efficiency,same_result",
                csv.toString().trim());
        refreshSaved();
        return "timing_logs/" + name;
    }

    /** Fills the "Saved results" list from timing_logs, newest first. */
    private void refreshSaved() {
        loadingSaved = true;
        savedBox.removeAllItems();
        try (Stream<Path> s = Files.list(SocWindow.TimingLog.DIR)) {
            s.filter(p -> p.getFileName().toString().matches("(speedtest|compare)_.*\\.csv"))
                    .sorted((x, y) -> stampOf(y).compareTo(stampOf(x)))
                    .forEach(p -> savedBox.addItem(new Saved(p, describe(p))));
        } catch (Exception ignored) { /* no saved results yet */ }
        loadingSaved = false;
    }

    /** The date-time stamp (yyyyMMdd_HHmmss) at the end of a saved result's file name. */
    private static String stampOf(Path p) {
        String n = p.getFileName().toString().replace(".csv", "");
        return n.substring(n.length() - 15);                       // yyyyMMdd_HHmmss
    }

    /** Readable name of a saved result, for example "2026-12-06 14:46   Compare 1x1 vs 4x3". */
    private static String describe(Path p) {
        String n = p.getFileName().toString().replace(".csv", "");
        String s = stampOf(p);
        String when = s.substring(0, 4) + "-" + s.substring(4, 6) + "-" + s.substring(6, 8) + " " + s.substring(9, 11) + ":" + s.substring(11, 13);
        if (n.startsWith("compare_")) {
            String[] parts = n.split("_");                         // compare, AxB, vs, CxD, date, time
            return when + "   Compare " + parts[1] + " vs " + parts[3];
        }
        return when + "   Full speed test";
    }

    /** Opens a saved result: fills the table, the chart and the summary. */
    private void load(Path p) {
        if (loadingSaved) return;
        try {
            List<String> lines = Files.readAllLines(p);
            table.setRowCount(0);
            bars.clear();
            int baseWorkers = 1;
            for (int i = 1; i < lines.size(); i++) {
                String[] c = lines.get(i).split(",");
                if (c.length == 8) c = Stream.concat(Stream.of("-"), Arrays.stream(c)).toArray(String[]::new);   // older files
                if (c.length < 9) continue;
                table.addRow(c);
                int workers = Integer.parseInt(c[3].trim());
                if (i == 1) baseWorkers = workers;
                double speedup = Double.parseDouble(c[6].replace("x", "").trim());
                bars.add(new Bar((c[0].equals("-") ? "" : c[0] + " ") + c[1] + "x" + c[2], speedup, (double) workers / baseWorkers));
            }
            chart.repaint();
            summary.setText("<html>Showing the saved result <b>" + describe(p) + "</b> (" + p.getFileName() + "). Run a test to make a new one.</html>");
        } catch (Exception ex) {
            summary.setText("Could not open " + p.getFileName() + ": " + ex.getMessage());
        }
    }

    /** Short description of a result: equal fingerprints = the runs found exactly the same things. */
    private static String fingerprint(Analyzer.Result[] results) {
        long lines = 0, failed = 0;
        java.util.TreeMap<String, Integer> threats = new java.util.TreeMap<>();
        for (Analyzer.Result r : results) {
            lines += r.lines;
            for (Alert a : r.alerts) threats.merge(a.title, 1, Integer::sum);
            for (int k : r.failedLogins.values()) failed += k;
        }
        return lines + "|" + failed + "|" + threats;
    }

    /** Speed-up per setting: blue bar = measured, dark line = perfect speed-up for that many workers. */
    private class Chart extends JPanel {
        Chart() {
            setPreferredSize(new Dimension(600, 230));
        }

        @Override
        protected void paintComponent(Graphics g0) {
            super.paintComponent(g0);
            Graphics2D g = (Graphics2D) g0;
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            Color text = UIManager.getColor("Label.foreground");
            g.setColor(text);
            g.drawString("Speed-up of each setting (blue = measured, dark line = perfect speed-up for that many workers)", 10, 16);
            if (bars.isEmpty()) {
                g.drawString("Press 'Run full speed test' (about a minute) or 'Compare'.", 10, 40);
                return;
            }
            double max = 1;
            for (Bar b : bars) max = Math.max(max, Math.max(b.ideal(), b.speedup()));
            int n = bars.size(), left = 40, top = 30, bottom = getHeight() - 24;
            int w = Math.max(10, Math.min(70, (getWidth() - left - 10) / n - 8));
            int step = Math.max(1, (int) Math.ceil(max / 5));
            g.setColor(Color.GRAY);
            for (int v = step; v <= max; v += step) {                // y axis: 2x, 4x, 6x ...
                int y = bottom - (int) ((bottom - top) * v / max);
                g.drawString(v + "x", 6, y + 4);
                g.drawLine(left - 4, y, getWidth() - 10, y);
            }
            for (int i = 0; i < n; i++) {
                Bar b = bars.get(i);
                int x = left + i * (w + 8);
                int h = (int) ((bottom - top) * b.speedup() / max);
                g.setColor(b.label().startsWith("A ") ? new Color(0x94A3B8) : new Color(0x3B82F6));
                g.fillRoundRect(x, bottom - h, w, h, 6, 6);
                int ideal = bottom - (int) ((bottom - top) * b.ideal() / max);
                g.setColor(Color.DARK_GRAY);
                g.fillRect(x - 2, ideal - 1, w + 4, 3);
                g.setColor(text);
                g.drawString(b.label(), x, getHeight() - 6);
                g.drawString(String.format(Locale.ROOT, "%.2f", b.speedup()), x, bottom - h - 4);
            }
        }
    }
}
