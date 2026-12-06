package ltde;

import com.formdev.flatlaf.FlatDarkLaf;
import com.formdev.flatlaf.FlatLaf;
import com.formdev.flatlaf.FlatLightLaf;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import javax.swing.JToggleButton;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.UIManager;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.SystemTray;
import java.awt.TrayIcon;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.awt.image.BufferedImage;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.function.Consumer;
import java.util.prefs.Preferences;

/**
 * The SOC window (runs on rank 0). It never calls MPI itself: it hands jobs to the MPI thread
 * ({@link #mpi}) and shows the results when they come back.
 */
public class SocWindow extends JFrame {
    /** Special job that tells the MPI thread to shut down. */
    public static final Runnable SHUTDOWN = () -> { };
    /** How often (seconds) live monitoring asks the devices for new logs; chosen in the header and remembered. */
    static int liveSeconds = Preferences.userRoot().node("ltde").getInt("liveSeconds", 15);
    private static final int[] INTERVALS = {5, 15, 30, 60};
    static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final Preferences PREFS = Preferences.userRoot().node("ltde");

    final Cluster cluster;
    final Store store = new Store();
    private final Consumer<Runnable> mpi;
    private volatile boolean busy;

    private final OverviewPanel overviewPanel;
    private final DevicesPanel devicesPanel;
    private final LogsPanel logsPanel;
    private final AlertsPanel alertsPanel;
    private final SpeedPanel speedPanel;
    final JTabbedPane tabs = new JTabbedPane();
    private final JLabel status = new JLabel(" ");
    private final JToggleButton pauseButton = new JToggleButton("Pause live");
    private final JButton refreshButton = new JButton("Refresh");
    private final Timer liveTimer = new Timer(liveSeconds * 1000, e -> collectNow());
    private TrayIcon tray;
    long lastUpdate;     // time of the last finished collection round

    /** Opens the window on the Swing thread, with the saved light or dark theme. */
    public static void open(Cluster cluster, Consumer<Runnable> mpi) {
        SwingUtilities.invokeLater(() -> {
            UIManager.put("ClassLoader", FlatLaf.class.getClassLoader());   // needed when MPJ loads our classes
            if (PREFS.getBoolean("dark", false)) FlatDarkLaf.setup(); else FlatLightLaf.setup();
            new SocWindow(cluster, mpi).setVisible(true);
        });
    }

    /** Builds the window (header, five tabs, status bar), then loads the full log history and starts the live timer. */
    private SocWindow(Cluster cluster, Consumer<Runnable> mpi) {
        super("LTDE - High-Performance Multi-Threaded Log Parsing and Threat Detection Engine");
        this.cluster = cluster;
        this.mpi = mpi;
        store.setDevices(cluster.devices);
        overviewPanel = new OverviewPanel(this);
        devicesPanel = new DevicesPanel(this);
        logsPanel = new LogsPanel(this);
        alertsPanel = new AlertsPanel(this);
        speedPanel = new SpeedPanel(this);

        setSize(1300, 820);
        setMinimumSize(new Dimension(1000, 640));
        setLocationRelativeTo(null);
        setIconImage(icon());
        setDefaultCloseOperation(DO_NOTHING_ON_CLOSE);
        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                liveTimer.stop();
                mpi.accept(SHUTDOWN);     // the MPI thread stops the agents and exits
                dispose();
            }
        });

        tabs.addTab("Overview", overviewPanel);
        tabs.addTab("Devices", devicesPanel);
        tabs.addTab("Logs", logsPanel);
        tabs.addTab("Alerts", alertsPanel);
        tabs.addTab("Speed Test (MPI)", speedPanel);
        tabs.setToolTipTextAt(4, "Measures how much faster LTDE is when work is split between MPI processes and threads");

        JPanel root = new JPanel(new BorderLayout());
        root.add(header(), BorderLayout.NORTH);
        root.add(tabs, BorderLayout.CENTER);
        status.setBorder(BorderFactory.createEmptyBorder(5, 12, 5, 12));
        root.add(status, BorderLayout.SOUTH);
        setContentPane(root);

        installTray();
        loadHistory();                // first: the whole log history, shared by all MPI processes
        liveTimer.start();            // then every few seconds
        new Timer(1000, e -> updateStatusAge()).start();
        if (Tutorial.firstLaunch()) SwingUtilities.invokeLater(() -> Tutorial.start(this));
    }

    /** Pauses or resumes live monitoring (the speed test pauses it so its timings are not disturbed). */
    void setLive(boolean on) {
        pauseButton.setSelected(!on);
        pauseButton.setText(on ? "Pause live" : "Resume live");
        refreshButton.setVisible(!on);
        if (on) liveTimer.start(); else liveTimer.stop();
        updateStatusAge();
    }

    /** True while live monitoring is running (not paused). */
    boolean isLive() {
        return liveTimer.isRunning();
    }

    private String lastStatus = "Starting...";

    /** Rewrites the status bar: LIVE or PAUSED, the last result, and how many seconds ago it came. */
    private void updateStatusAge() {
        String age = lastUpdate == 0 ? "" : " (" + Math.max(0, (System.currentTimeMillis() - lastUpdate) / 1000) + " s ago)";
        status.setText((isLive() ? "● LIVE - new logs every " + liveSeconds + " s" : "■ PAUSED - press Refresh or Resume live")
                + "   |   " + lastStatus + age);
    }

    /** Sets the message part of the status bar. */
    void setStatus(String s) {
        lastStatus = s;
        updateStatusAge();
    }

    /** The dark header: title, number of devices and processes, and the buttons (update interval, pause, refresh, import, export, tutorial, theme). */
    private JPanel header() {
        JPanel h = new JPanel(new BorderLayout());
        h.setBackground(new Color(0x0F172A));
        h.setBorder(BorderFactory.createEmptyBorder(10, 16, 10, 16));
        int hosts = (int) java.util.Arrays.stream(cluster.devices).map(d -> d.host).distinct().count();
        JLabel title = new JLabel("<html><span style='font-size:15px;color:white'><b>LTDE</b></span>"
                + "<span style='color:#CBD5E1'> &nbsp;High-Performance Multi-Threaded Log Parsing and Threat Detection Engine</span>"
                + "<br><span style='color:#94A3B8'>" + hosts + " device(s) &middot; " + cluster.size
                + " MPI process(es) &middot; SOC server: " + cluster.me.host + " (" + cluster.me.ip + ")</span></html>");
        h.add(title, BorderLayout.WEST);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        buttons.setOpaque(false);
        pauseButton.setToolTipText("LTDE asks the devices for new logs at the chosen interval. Pause to freeze the view.");
        // "Update every" drop-down: how often live monitoring fetches new logs (remembered between runs)
        javax.swing.JComboBox<String> interval = new javax.swing.JComboBox<>();
        for (int s : INTERVALS) interval.addItem("Update every " + s + " s");
        for (int i = 0; i < INTERVALS.length; i++) if (INTERVALS[i] == liveSeconds) interval.setSelectedIndex(i);
        interval.setToolTipText("How often the devices are asked for new logs. 15-30 s keeps the load very low.");
        interval.setFocusable(false);
        interval.setName("tut.interval");
        interval.addActionListener(e -> {
            liveSeconds = INTERVALS[interval.getSelectedIndex()];
            PREFS.putInt("liveSeconds", liveSeconds);
            liveTimer.setDelay(liveSeconds * 1000);
            liveTimer.setInitialDelay(liveSeconds * 1000);
            if (liveTimer.isRunning()) liveTimer.restart();
            updateStatusAge();
        });
        buttons.add(interval);
        pauseButton.addActionListener(e -> setLive(!pauseButton.isSelected()));
        refreshButton.setToolTipText("Get the newest logs once (while live monitoring is paused)");
        refreshButton.addActionListener(e -> collectNow());
        refreshButton.setVisible(false);
        JButton importBtn = new JButton("Import logs...");
        importBtn.setToolTipText("Analyse a log file from anywhere (split between all MPI processes)");
        importBtn.addActionListener(e -> importFile());
        JButton exportBtn = new JButton("Export...");
        exportBtn.setToolTipText("Save logs or alerts as CSV (Excel) or JSON (can be imported again)");
        exportBtn.addActionListener(e -> exportData());
        JButton tour = new JButton("Tutorial");
        tour.addActionListener(e -> Tutorial.start(this));
        JButton theme = new JButton("Light / Dark");
        theme.addActionListener(e -> toggleTheme());
        pauseButton.setName("tut.live");
        importBtn.setName("tut.import");
        exportBtn.setName("tut.export");
        tour.setName("tut.tutorial");
        for (javax.swing.AbstractButton b : new javax.swing.AbstractButton[]{pauseButton, refreshButton, importBtn, exportBtn, tour, theme}) {
            b.setFocusable(false);
            buttons.add(b);
        }
        h.add(buttons, BorderLayout.EAST);
        return h;
    }

    // ------------------------------------------------------------------ actions

    /**
     * Loads the WHOLE log history of the ticked devices in one MPI round: Bcast the order, every MPI process on a computer
     * reads a different slice of its logs with several threads, Gather brings it all back.
     */
    void loadHistory() {
        busy = true;
        int[][] s = store.historySlices(cluster.devices);
        int threads = defaultThreads();
        setStatus("Loading the full log history with " + cluster.size + " MPI process(es) x " + threads
                + " thread(s) each... (only the first time, it can take a little while)");
        mpi.accept(() -> {
            try {
                long start = System.currentTimeMillis();
                Analyzer.Result[] results = cluster.history(s[0], s[1], threads);
                long total = System.currentTimeMillis() - start;
                SwingUtilities.invokeLater(() -> {
                    List<Alert> fresh = store.add(results, null);
                    refreshViews();
                    long lines = 0;
                    StringBuilder perRank = new StringBuilder();
                    for (Analyzer.Result r : results) {
                        lines += r.lines;
                        perRank.append(perRank.length() == 0 ? "" : ", ").append("rank ").append(r.rank).append(": ")
                                .append(String.format("%,d", r.lines));
                    }
                    lastUpdate = System.currentTimeMillis();
                    setStatus(String.format("Full history loaded: %,d log lines and %d alerts in %.1f s (%s)",
                            lines, fresh.size(), total / 1000.0, perRank));
                    TimingLog.append("history_loads.csv", "time,processes,threads,lines,alerts,ms",
                            LocalDateTime.now() + "," + cluster.size + "," + threads + "," + lines + "," + fresh.size() + "," + total);
                });
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> setStatus("Loading the history failed: " + ex));
            } finally {
                busy = false;
            }
        });
    }

    /** Asks the selected devices for their new logs (one MPI round). */
    void collectNow() {
        if (busy) return;
        busy = true;
        boolean[] mask = store.collectMask(cluster.devices);
        mpi.accept(() -> {
            try {
                long start = System.currentTimeMillis();
                Analyzer.Result[] results = cluster.collect(mask, 4);
                long total = System.currentTimeMillis() - start;
                SwingUtilities.invokeLater(() -> {
                    List<Alert> fresh = store.add(results, null);
                    long lines = 0, maxCompute = 0;
                    int devices = 0;
                    for (Analyzer.Result r : results) {
                        lines += r.lines;
                        maxCompute = Math.max(maxCompute, r.computeMs);
                        if (r.computeMs > 0) devices++;
                    }
                    if (lines > 0 || !fresh.isEmpty()) {
                        refreshViews();                       // something new: update every tab
                    } else {
                        devicesPanel.refresh();               // nothing new: only "last update" changes (saves work)
                        overviewPanel.refresh();
                    }
                    lastUpdate = System.currentTimeMillis();
                    setStatus(String.format("%d device(s) answered: %,d new log lines, %d new alerts, MPI round %d ms   |   %,d logs and %,d alerts stored",
                            devices, lines, fresh.size(), total, store.totalEvents(), store.totalAlerts()));
                    notifyUser(fresh);
                    TimingLog.collection(devices, lines, fresh.size(), total, maxCompute);
                });
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> setStatus("Collection failed: " + ex));
            } finally {
                busy = false;
            }
        });
    }

    /** Runs a distributed file analysis on the MPI thread and gives the results to {@code done} (on the GUI thread). */
    void analyze(byte[] data, String name, int processes, int threads, boolean keepEvents,
                 Consumer<Analyzer.Result[]> done, Consumer<Long> wallMs) {
        if (busy) {                   // a live round is running: try again in a moment
            Timer retry = new Timer(300, e -> analyze(data, name, processes, threads, keepEvents, done, wallMs));
            retry.setRepeats(false);
            retry.start();
            return;
        }
        busy = true;
        mpi.accept(() -> {
            try {
                long start = System.currentTimeMillis();
                Analyzer.Result[] r = cluster.analyze(data, name, processes, threads, keepEvents);
                long ms = System.currentTimeMillis() - start;
                SwingUtilities.invokeLater(() -> {
                    if (wallMs != null) wallMs.accept(ms);
                    done.accept(r);
                });
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this, "Analysis failed: " + ex));
            } finally {
                busy = false;
            }
        });
    }

    /** Import: a log file is split between ALL MPI processes, analysed, and its logs/alerts are added. */
    private void importFile() {
        JFileChooser fc = new JFileChooser(new File("."));
        fc.setDialogTitle("Import a log file (Windows/Linux/web/JSON, or a JSON export of LTDE)");
        if (fc.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        Path file = fc.getSelectedFile().toPath();
        try {
            byte[] data = ExportImport.read(file);
            String name = file.getFileName().toString();
            setStatus("Importing " + name + " using all " + cluster.size + " MPI processes...");
            long[] ms = new long[1];
            analyze(data, name, cluster.size, defaultThreads(), true, results -> {
                List<Alert> fresh = store.add(results, name);
                refreshViews();
                long lines = 0;
                for (Analyzer.Result r : results) lines += r.lines;
                setStatus(String.format("Imported %s: %,d lines, %d alerts in %,d ms (split between %d MPI processes x %d threads)",
                        name, lines, fresh.size(), ms[0], cluster.size, defaultThreads()));
                JOptionPane.showMessageDialog(this, String.format("Imported %s%n%n%,d log lines, %d alerts.%nIt appears as device \"Imported: %s\".",
                        name, lines, fresh.size(), name));
                tabs.setSelectedComponent(logsPanel);
            }, t -> ms[0] = t);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Could not read the file: " + ex.getMessage());
        }
    }

    /** Export of what is currently shown (selected devices) as CSV or re-importable JSON Lines. */
    private void exportData() {
        String[] options = {"Logs as CSV (Excel)", "Logs as JSON (can be imported again)", "Alerts as CSV (Excel)"};
        int choice = JOptionPane.showOptionDialog(this, "Export the logs/alerts of the devices ticked on the Devices tab.",
                "Export", JOptionPane.DEFAULT_OPTION, JOptionPane.QUESTION_MESSAGE, null, options, options[0]);
        if (choice < 0) return;
        JFileChooser fc = new JFileChooser(new File("."));
        String stamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd_HHmm"));
        fc.setSelectedFile(new File(choice == 2 ? "alerts_" + stamp + ".csv" : choice == 1 ? "logs_" + stamp + ".jsonl" : "logs_" + stamp + ".csv"));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        Path f = fc.getSelectedFile().toPath();
        try {
            int n = switch (choice) {
                case 0 -> ExportImport.logsToCsv(f, store.logs(LogEvent.Level.INFO, "", Integer.MAX_VALUE, null));
                case 1 -> ExportImport.logsToJson(f, store.logs(LogEvent.Level.INFO, "", Integer.MAX_VALUE, null));
                default -> ExportImport.alertsToCsv(f, store.alerts(Threat.Severity.LOW, ""));
            };
            JOptionPane.showMessageDialog(this, String.format("Exported %,d rows to%n%s", n, f));
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Export failed: " + ex.getMessage());
        }
    }

    /** Formats a time (milliseconds since 1970) as yyyy-MM-dd HH:mm:ss in local time. */
    static String time(long ms) {
        return LocalDateTime.ofInstant(java.time.Instant.ofEpochMilli(ms), java.time.ZoneId.systemDefault()).format(TIME);
    }

    /** Threads per MPI process: this computer's cores shared by the processes running on it. */
    int defaultThreads() {
        long here = java.util.Arrays.stream(cluster.devices).filter(d -> d.host.equals(cluster.me.host)).count();
        return Math.max(1, cluster.me.cores / (int) Math.max(1, here));
    }

    /** Refreshes every tab after new data has arrived. */
    void refreshViews() {
        overviewPanel.refresh();
        devicesPanel.refresh();
        logsPanel.refresh();
        alertsPanel.refresh();
    }

    /** Switches between the light and dark theme and remembers the choice. */
    private void toggleTheme() {
        boolean dark = !FlatLaf.isLafDark();
        PREFS.putBoolean("dark", dark);
        if (dark) FlatDarkLaf.setup(); else FlatLightLaf.setup();
        FlatLaf.updateUI();
    }

    /** Shows a Windows notification for the first new high or critical alert of a round. */
    private void notifyUser(List<Alert> fresh) {
        if (tray == null) return;
        for (Alert a : fresh) {
            if (a.threat.severity.ordinal() >= Threat.Severity.HIGH.ordinal()) {
                tray.displayMessage(a.threat.title + " on " + a.device, a.details, TrayIcon.MessageType.WARNING);
                return;   // one notification per round is enough
            }
        }
    }

    /** Puts LTDE's icon in the system tray (needed for Windows notifications). */
    private void installTray() {
        try {
            if (!SystemTray.isSupported()) return;
            tray = new TrayIcon(icon(), "LTDE");
            tray.setImageAutoSize(true);
            SystemTray.getSystemTray().add(tray);
        } catch (Exception e) {
            tray = null;
        }
    }

    /** A small shield icon drawn in code. */
    private static BufferedImage icon() {
        BufferedImage img = new BufferedImage(32, 32, BufferedImage.TYPE_INT_ARGB);
        java.awt.Graphics2D g = img.createGraphics();
        g.setRenderingHint(java.awt.RenderingHints.KEY_ANTIALIASING, java.awt.RenderingHints.VALUE_ANTIALIAS_ON);
        g.setColor(new Color(0x2563EB));
        g.fillPolygon(new int[]{16, 29, 27, 16, 5, 3}, new int[]{2, 7, 20, 30, 20, 7}, 6);
        g.setColor(Color.WHITE);
        g.fillRect(10, 11, 12, 3);
        g.fillRect(10, 17, 8, 3);
        g.dispose();
        return img;
    }

    /** Small helper to write timing logs (one CSV per kind). */
    static final class TimingLog {
        static final Path DIR = Path.of("timing_logs");

        static void collection(int devices, long lines, int alerts, long totalMs, long maxComputeMs) {
            append("collection_rounds.csv", "time,devices,new_lines,new_alerts,mpi_round_ms,slowest_device_ms",
                    LocalDateTime.now() + "," + devices + "," + lines + "," + alerts + "," + totalMs + "," + maxComputeMs);
        }

        static void append(String file, String header, String row) {
            try {
                Files.createDirectories(DIR);
                Path f = DIR.resolve(file);
                if (!Files.exists(f)) Files.writeString(f, header + "\n");
                Files.writeString(f, row + "\n", java.nio.file.StandardOpenOption.APPEND);
            } catch (Exception ignored) { /* logging must never stop the program */ }
        }
    }
}
