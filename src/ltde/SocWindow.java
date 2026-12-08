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
    /** Special job: stop everything and ask the launcher to start the cluster again (re-adds agents that came back). */
    public static final Runnable RESTART = () -> { };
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
    private final CoveragePanel coveragePanel;
    final JTabbedPane tabs = new JTabbedPane();
    private final JLabel status = new JLabel(" ");
    private final JToggleButton pauseButton = new JToggleButton("Pause live");
    private final JButton refreshButton = new JButton("Refresh");
    private final Timer liveTimer = new Timer(liveSeconds * 1000, e -> collectNow());
    /** Every 10 s: a heartbeat round when nothing else ran, so the Devices tab always shows who is Online / Slow / Offline. */
    private final Timer heartbeat = new Timer(10_000, e -> heartbeatNow());
    private TrayIcon tray;
    long lastUpdate;     // time of the last finished collection round

    /** Opens the window on the Swing thread, with the saved light or dark theme. */
    public static void open(Cluster cluster, Consumer<Runnable> mpi) {
        SwingUtilities.invokeLater(() -> {
            UIManager.put("ClassLoader", FlatLaf.class.getClassLoader());   // needed when MPJ loads our classes
            applyTheme(PREFS.getBoolean("dark", false));
            new SocWindow(cluster, mpi).setVisible(true);
        });
    }

    /**
     * Light theme, or a deep navy dark theme. FlatLaf's own dark theme is a grey (#3C3F41); its colour variables are
     * replaced here so the dark mode matches the navy header.
     */
    static void applyTheme(boolean dark) {
        if (dark) {
            FlatLaf.setGlobalExtraDefaults(java.util.Map.of(
                    "@background", "#0F172A",            // window and panels (slate 900)
                    "@foreground", "#E2E8F0",            // text
                    "@componentBackground", "#16213A",   // tables, text fields, lists
                    "@buttonBackground", "#1E293B",
                    "@menuBackground", "#0B1222",
                    "@accentColor", "#3B82F6",           // selection, focus, tab underline
                    "Table.alternateRowColor", "#131D33",
                    "TableHeader.background", "#1E293B",
                    "Component.borderColor", "#334155",
                    "Separator.foreground", "#334155"));
            FlatDarkLaf.setup();
        } else {
            FlatLaf.setGlobalExtraDefaults(null);
            FlatLightLaf.setup();
        }
    }

    /** Builds the window (header, five tabs, status bar), then loads the full log history and starts the live timer. */
    private SocWindow(Cluster cluster, Consumer<Runnable> mpi) {
        super("LTDE - High-Performance Multi-Threaded Log Parsing and Threat Detection Engine");
        this.cluster = cluster;
        this.mpi = mpi;
        store.setDevices(cluster.devices);
        cluster.customRules = Sigma.readFolder(java.nio.file.Path.of("rules"));     // the SOC's own Sigma rules (sent to every agent)
        Db db = Db.open(java.nio.file.Path.of("data"), msg -> SwingUtilities.invokeLater(() -> setStatus(msg)));
        long[] restored = store.loadSaved(db, 200_000);
        overviewPanel = new OverviewPanel(this);
        devicesPanel = new DevicesPanel(this);
        logsPanel = new LogsPanel(this);
        alertsPanel = new AlertsPanel(this);
        speedPanel = new SpeedPanel(this);
        coveragePanel = new CoveragePanel(this);

        setSize(1300, 820);
        setMinimumSize(new Dimension(1000, 640));
        setLocationRelativeTo(null);
        setIconImage(icon());
        setDefaultCloseOperation(DO_NOTHING_ON_CLOSE);
        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                liveTimer.stop();
                heartbeat.stop();
                if (store.db != null) store.db.close();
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
        tabs.addTab("ATT&CK coverage", coveragePanel);
        tabs.setToolTipTextAt(5, "Which MITRE ATT&CK techniques LTDE's rules detect, and how often each was seen");

        JPanel root = new JPanel(new BorderLayout());
        root.add(header(), BorderLayout.NORTH);
        root.add(tabs, BorderLayout.CENTER);
        status.setBorder(BorderFactory.createEmptyBorder(5, 12, 5, 12));
        root.add(status, BorderLayout.SOUTH);
        setContentPane(root);

        installTray();
        if (restored[0] + restored[1] > 0) {
            setStatus(String.format("Restored from the database: %,d alerts and %,d saved logs of devices not connected now", restored[1], restored[0]));
        }
        loadHistory();                // first: the whole log history, shared by all MPI processes
        liveTimer.start();            // then every few seconds
        heartbeat.start();
        new Timer(30_000, e -> checkOfflineAgents()).start();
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
        h.setBackground(new Color(0x0B1222));
        h.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, new Color(0x1E293B)),
                BorderFactory.createEmptyBorder(10, 16, 10, 16)));      // thin line separates it from the dark theme
        int hosts = (int) java.util.Arrays.stream(cluster.devices).map(d -> d.host).distinct().count();
        String secure = MpiSetup.readKey().isEmpty() || cluster.size == 1 ? "" : " &middot; &#128274; encrypted";
        JLabel title = new JLabel("<html><span style='font-size:15px;color:white'><b>LTDE</b></span>"
                + "<span style='color:#CBD5E1'> &nbsp;High-Performance Multi-Threaded Log Parsing and Threat Detection Engine</span>"
                + "<br><span style='color:#94A3B8'>" + hosts + " device(s) &middot; " + cluster.size
                + " MPI process(es) &middot; SOC server: " + cluster.me.host + " (" + cluster.me.ip + ")" + secure + "</span></html>");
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
        boolean[] usable = new boolean[cluster.size];
        for (int r = 0; r < usable.length; r++) usable[r] = cluster.state[r] != Cluster.State.OFFLINE && !cluster.isDead(r);
        int[][] s = store.historySlices(cluster.devices, usable);
        int threads = defaultThreads();
        // Windows needs about 1 ms to render each event, so the history is loaded NEWEST FIRST in three rounds:
        // the last 24 hours appear within seconds, older logs are added in the background.
        DateTimeFormatter utc = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(java.time.ZoneOffset.UTC);
        java.time.Instant now = java.time.Instant.now();
        String day = utc.format(now.minus(java.time.Duration.ofDays(1))), week = utc.format(now.minus(java.time.Duration.ofDays(7)));
        String[][] rounds = {{day, null, "the last 24 hours"}, {week, day, "the last 7 days"}, {null, week, "all older logs"}};
        long[] totals = new long[2];                      // lines, alerts (only used on the GUI thread)
        setStatus("Loading the newest logs (last 24 hours) with " + cluster.size + " MPI process(es) x " + threads + " thread(s)...");
        mpi.accept(() -> {
            try {
                long start = System.currentTimeMillis();
                for (int i = 0; i < rounds.length; i++) {
                    String[] r = rounds[i];
                    boolean last = i == rounds.length - 1, older = i > 0;
                    String next = last ? null : rounds[i + 1][2];
                    // older rounds use Windows' fast raw format; the readable text is fetched when a log is opened
                    Analyzer.Result[] results = cluster.history(s[0], s[1], threads, r[0], r[1], older);
                    long total = System.currentTimeMillis() - start;
                    SwingUtilities.invokeLater(() -> {
                        List<Alert> fresh = store.add(results, null, older);
                        store.updateHealth(cluster);
                        refreshViews();
                        for (Analyzer.Result x : results) totals[0] += x.lines;
                        totals[1] += fresh.size();
                        lastUpdate = System.currentTimeMillis();
                        if (!last) {
                            setStatus(String.format("%,d log lines loaded (%s) in %.1f s - now loading %s in the background...",
                                    totals[0], r[2], total / 1000.0, next));
                        } else {
                            setStatus(String.format("Full history loaded: %,d log lines and %d alerts in %.1f s",
                                    totals[0], totals[1], total / 1000.0));
                            TimingLog.append("history_loads.csv", "time,processes,threads,lines,alerts,ms",
                                    LocalDateTime.now() + "," + cluster.size + "," + threads + "," + totals[0] + "," + totals[1] + "," + total);
                        }
                    });
                }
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
                Analyzer.Result[] results = cluster.collect(mask, 4, Math.max(30_000L, liveSeconds * 2000L));
                long total = System.currentTimeMillis() - start;
                SwingUtilities.invokeLater(() -> {
                    List<Alert> fresh = store.add(results, null);
                    store.updateHealth(cluster);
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
                    int missing = 0;
                    for (Analyzer.Result r : results) if (r.missing) missing++;
                    setStatus(String.format("%d device(s) answered%s: %,d new log lines, %d new alerts, MPI round %d ms   |   %,d logs and %,d alerts stored",
                            devices, missing > 0 ? " (" + missing + " did not answer in time)" : "", lines, fresh.size(), total,
                            store.totalEvents(), store.totalAlerts()));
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
                store.updateHealth(cluster);
                refreshViews();
                long lines = 0;
                int redone = 0;
                for (Analyzer.Result r : results) {
                    lines += r.lines;
                    if (r.rerunBy != null) redone++;
                }
                if (redone > 0) setStatus(redone + " process(es) did not answer; their pieces were analysed again by the SOC server.");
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
        coveragePanel.refresh();
    }

    // ------------------------------------------------------------------ fault tolerance, response actions, raw logs

    /** Heartbeat round (only when no other round ran for 10 s): shows who is Online / Slow / Offline. */
    private void heartbeatNow() {
        if (busy || cluster.size == 1 || System.currentTimeMillis() - cluster.lastRoundEnd < 9_000) return;
        busy = true;
        mpi.accept(() -> {
            try {
                cluster.ping();
                SwingUtilities.invokeLater(() -> {
                    store.updateHealth(cluster);
                    devicesPanel.refresh();
                    overviewPanel.refresh();
                });
            } catch (Exception ignored) {
            } finally {
                busy = false;
            }
        });
    }

    /** Offline devices: does their agent (daemon) answer again? Then they can be re-added with Restart cluster. */
    private void checkOfflineAgents() {
        java.util.Map<String, String> offline = store.offlineDevices();
        if (offline.isEmpty()) return;
        new Thread(() -> offline.forEach((host, ip) -> {
            if (MpiSetup.daemonRunning(ip)) SwingUtilities.invokeLater(() -> {
                store.markAgentBack(host);
                devicesPanel.refresh();
            });
        }), "agent check").start();
    }

    /** Stops the cluster and asks the launcher to start it again with every agent that is reachable now. */
    void restartCluster() {
        int ok = JOptionPane.showConfirmDialog(this, "<html>Restart the MPI cluster?<br><br>LTDE closes and the launcher starts it again with every "
                + "agent that answers now - devices that were offline and came back are added again.<br>Alerts and their status are kept "
                + "(they are saved in the database).</html>", "Restart cluster", JOptionPane.OK_CANCEL_OPTION);
        if (ok != JOptionPane.OK_OPTION) return;
        liveTimer.stop();
        heartbeat.stop();
        if (store.db != null) store.db.close();
        mpi.accept(RESTART);
        dispose();
    }

    /** The rank that runs on that computer (its collector rank), or -1. */
    int rankOf(String host) {
        for (DeviceInfo d : cluster.devices) if (d.host.equals(host) && d.collector) return d.rank;
        return -1;
    }

    /** Sends a response action to the computer's MPI process; the answer is given to {@code done} on the GUI thread. */
    void respond(String host, String action, String target, Consumer<String> done) {
        int r = rankOf(host);
        if (r < 0) {
            done.accept("Not done: " + host + " is not connected in this session.");
            return;
        }
        mpi.accept(() -> {
            String reply;
            try {
                Analyzer.Result res = cluster.respond(r, action, target);
                reply = res.missing ? "No answer from " + host + " (offline?) - nothing was confirmed." : res.reply != null ? res.reply : res.error;
            } catch (Exception e) {
                reply = "Failed: " + e;
            }
            String text = reply;
            if (store.db != null) store.db.logAction(host, action, target, text, System.getProperty("user.name"));
            SwingUtilities.invokeLater(() -> done.accept(text));
        });
    }

    /** Fetches Windows' readable message for a log that was loaded in the fast raw format, then calls {@code done}. */
    void render(LogEvent e, Runnable done) {
        int r = rankOf(e.device);
        if (r < 0 || e.recordId <= 0 || e.channel == null) return;
        mpi.accept(() -> {
            try {
                Analyzer.Result res = cluster.render(r, e.channel, new long[]{e.recordId});
                String msg = res.rendered == null ? null : res.rendered.get(e.recordId);
                if (msg != null) {
                    SwingUtilities.invokeLater(() -> {
                        e.message = msg;
                        e.raw = false;
                        if (store.db != null) store.db.updateMessage(e);
                        done.run();
                    });
                }
            } catch (Exception ignored) { }
        });
    }

    /** Reloads the custom Sigma rules from the rules folder (sent to every agent with the next order). */
    java.util.List<String> reloadRules() {
        cluster.customRules = Sigma.readFolder(java.nio.file.Path.of("rules"));
        return Sigma.setCustom(cluster.customRules);
    }

    /** Switches between the light and dark theme and remembers the choice. */
    private void toggleTheme() {
        boolean dark = !FlatLaf.isLafDark();
        PREFS.putBoolean("dark", dark);
        applyTheme(dark);
        FlatLaf.updateUI();
    }

    /** Shows a Windows notification for the first new high or critical alert of a round. */
    private void notifyUser(List<Alert> fresh) {
        if (tray == null) return;
        for (Alert a : fresh) {
            if (a.severity.ordinal() >= Threat.Severity.HIGH.ordinal()) {
                tray.displayMessage(a.title + " on " + a.device, a.details, TrayIcon.MessageType.WARNING);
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
