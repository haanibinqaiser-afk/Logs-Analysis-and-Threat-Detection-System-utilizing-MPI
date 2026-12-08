package ltde;

import com.formdev.flatlaf.FlatLightLaf;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.ButtonGroup;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/**
 * LTDE Launcher - a normal (non-MPI) program that prepares and starts the MPI job:
 * <ul>
 *   <li><b>This computer only</b>: N processes on this PC (MPJ "multicore").</li>
 *   <li><b>Several computers</b>: finds PCs that run the MPJ daemon on the local network, writes the machines file
 *       (this PC first, so it becomes rank 0 = the SOC server) and starts the job over the network (MPJ "niodev").</li>
 *   <li><b>Join as an agent</b>: starts the MPJ daemon so the SOC computer can start an LTDE process here.</li>
 * </ul>
 */
public class Launcher extends JFrame {
    static final int DAEMON_PORT = MpiSetup.DAEMON_PORT;   // port of the MPJ Express daemon (same on every computer)
    static final String FULL_NAME = "High-Performance Multi-Threaded Log Parsing and Threat Detection Engine";
    /** How long a started job may take until every process has joined; after that the launcher gives up and cleans up. */
    static final int JOIN_TIMEOUT_SECONDS = 90;

    private final Path appJar = findAppJar();
    private final Path mpjHome = MpiSetup.mpjSource(appJar);
    private final Path workDir = MpiSetup.HOME;      // the same folder on every computer (see MpiSetup)
    private final String myIp = DeviceInfo.lanAddress();
    private final String myName = hostName();

    private final JRadioButton single = new JRadioButton("This computer only", true);
    private final JRadioButton multi = new JRadioButton("Several computers (distributed)");
    private final JRadioButton agent = new JRadioButton("Join as an agent (let the SOC computer use this PC)");
    private final javax.swing.JTextField socKey = new javax.swing.JTextField(24), agentKey = new javax.swing.JTextField(24);
    private final JSpinner processes = new JSpinner(new SpinnerNumberModel(4, 1, 64, 1));
    private final JSpinner perComputer = new JSpinner(new SpinnerNumberModel(1, 1, 16, 1));
    private final DefaultTableModel computers = new DefaultTableModel(new Object[]{"Use", "IP address", "Computer name", "Status"}, 0) {
        @Override public Class<?> getColumnClass(int c) { return c == 0 ? Boolean.class : String.class; }

        @Override public boolean isCellEditable(int r, int c) { return c == 0 && r > 0; }
    };
    private final JPanel computersCard = new JPanel(new BorderLayout(0, 8));
    private final JPanel agentCard = new JPanel(new BorderLayout(0, 8));
    private final JButton start = new JButton("Start LTDE");
    private final JTextArea log = new JTextArea(9, 80);
    private final JLabel environment = new JLabel();
    private volatile Process running;

    /** Opens the launcher window. The launcher itself does not use MPI; it starts the MPI job. */
    public static void main(String[] args) throws Exception {
        if (args.length > 0 && (args[0].equals("--agent") || args[0].equals("--stop-agent"))) {
            headlessAgent(args);
            return;
        }
        SwingUtilities.invokeLater(() -> {
            FlatLightLaf.setup();
            Launcher l = new Launcher();
            // closing the launcher also stops a job it started and the MPJ daemon it started, so nothing is left running
            // in the background (if the launcher is killed instead, the daemon's Guard notices and closes it by itself)
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                Process p = l.running;
                if (p != null && p.isAlive()) MpiSetup.killTree(p.pid());
                MpiSetup.releaseDaemon();
            }));
            l.setVisible(true);
        });
    }

    /**
     * Agent without a window (Linux servers, see ltde-agent.sh): java -jar LTDE.jar --agent --key=KEY
     * sets up the LTDE folder (~/ltde), saves the cluster key and starts the MPJ daemon with its Guard.
     * --stop-agent stops them. The key can also come from the LTDE_KEY environment variable.
     */
    private static void headlessAgent(String[] args) throws Exception {
        if (args[0].equals("--stop-agent")) {
            MpiSetup.stopDaemon();
            System.out.println("LTDE agent stopped.");
            return;
        }
        String key = System.getenv().getOrDefault("LTDE_KEY", "");
        for (String a : args) if (a.startsWith("--key=")) key = a.substring(6);
        if (key.isBlank()) key = MpiSetup.readKey();
        if (key.isBlank()) {
            System.out.println("Give the cluster key shown on the SOC computer: --key=XXXX-XXXX-XXXX-XXXX-XXXX");
            System.exit(2);
        }
        MpiSetup.install(findAppJar(), System.out::println);
        MpiSetup.writeKey(key);
        System.out.println("LTDE folder: " + MpiSetup.HOME + "   cluster key fingerprint: " + Seal.of(key).fingerprint);
        boolean ok = MpiSetup.startDaemon(System.out::println, true);   // keeps running until --stop-agent
        System.out.println(ok ? "LTDE agent running (until: --stop-agent). Add this computer on the SOC: " + DeviceInfo.lanAddress()
                + "  (open TCP 25000-40100 from the SOC's network; keep port " + MpiSetup.INTERNAL_DAEMON_PORT + " closed)"
                : "The agent did not start - see " + MpiSetup.HOME.resolve("daemon.log"));
        System.exit(ok ? 0 : 1);
    }

    /** Builds the launcher window: the three modes, the computers table, the agent box and the start / output area. */
    private Launcher() {
        super("LTDE Launcher");
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setSize(940, 760);
        setLocationRelativeTo(null);

        JPanel header = new JPanel(new BorderLayout());
        header.setBackground(new Color(0x0F172A));
        header.setBorder(BorderFactory.createEmptyBorder(12, 18, 12, 18));
        header.add(new JLabel("<html><span style='font-size:16px;color:white'><b>LTDE Launcher</b></span><br>"
                + "<span style='color:#94A3B8'>" + FULL_NAME + "</span></html>"), BorderLayout.WEST);
        JButton help = new JButton("How to connect computers?");
        help.addActionListener(e -> JOptionPane.showMessageDialog(this, "<html><body style='width:420px'>"
                + "<b>One computer</b><br>Choose <i>This computer only</i>, pick the number of MPI processes, press <i>Start LTDE</i>.<br><br>"
                + "<b>Several computers (same Wi-Fi or network cable)</b><ol>"
                + "<li>Unzip the <b>same LTDE version</b> on every computer (any folder). Nothing else needs to be installed: "
                + "LTDE brings its own Java and MPJ Express and sets them up in " + MpiSetup.HOME + ".</li>"
                + "<li>On every <b>other</b> computer: open this launcher, choose <i>Join as an agent</i>, press <i>Start agent</i>. "
                + "When Windows asks for permission (to open the firewall), press <i>Yes</i>.</li>"
                + "<li>On <b>your</b> computer (the SOC server): choose <i>Several computers</i>, press "
                + "<i>Find computers on my network</i> (or <i>Add IP...</i> with the address shown on the agent), then <i>Start LTDE</i>.</li></ol>"
                + "Your computer becomes MPI rank 0 and shows the window; every agent collects its own logs and helps with analysis.</body></html>",
                "How to connect computers", JOptionPane.INFORMATION_MESSAGE));
        JPanel helpBox = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        helpBox.setOpaque(false);
        helpBox.add(help);
        header.add(helpBox, BorderLayout.EAST);

        ButtonGroup g = new ButtonGroup();
        for (JRadioButton b : new JRadioButton[]{single, multi, agent}) {
            g.add(b);
            b.setFont(b.getFont().deriveFont(Font.BOLD, 14f));
            b.addActionListener(e -> updateMode());
        }
        JPanel modes = card("1. How do you want to run LTDE?");
        modes.setLayout(new BoxLayout(modes, BoxLayout.Y_AXIS));
        modes.add(row(single, new JLabel("   MPI processes:"), processes, hint("   all processes run on this PC")));
        modes.add(row(multi, hint("   this PC is the SOC server, the others send their logs")));
        modes.add(row(agent, hint("   use this on the other computers first")));

        // ---- computers (several computers mode)
        computers.addRow(new Object[]{true, myIp, myName + " (this PC - SOC server)", "This computer"});
        JTable table = new JTable(computers);
        table.setRowHeight(26);
        table.getColumnModel().getColumn(0).setMaxWidth(50);
        JScrollPane tableScroll = new JScrollPane(table);
        tableScroll.setPreferredSize(new Dimension(800, 150));
        JButton find = new JButton("Find computers on my network");
        find.addActionListener(e -> findComputers());
        JButton add = new JButton("Add IP...");
        add.addActionListener(e -> addComputer());
        JButton remove = new JButton("Remove");
        remove.addActionListener(e -> {
            int r = table.getSelectedRow();
            if (r > 0) computers.removeRow(r);
        });
        JButton check = new JButton("Check connections");
        check.addActionListener(e -> checkComputers());
        computersCard.setBorder(cardBorder("2. Computers"));
        JButton newKey = new JButton("New key");
        newKey.setToolTipText("Make a new random cluster key (then enter it on every agent)");
        newKey.addActionListener(e -> socKey.setText(Seal.newPassphrase()));
        socKey.setText(MpiSetup.readKey());
        socKey.setFont(new Font(Font.MONOSPACED, Font.BOLD, 13));
        JPanel computerRows = new JPanel(new java.awt.GridLayout(2, 1));
        computerRows.add(row(find, add, remove, check, new JLabel("   Processes per computer:"), perComputer));
        computerRows.add(row(new JLabel("Cluster key:"), socKey, newKey,
                hint("  type the SAME key on every agent - jobs are signed with it and all traffic is encrypted")));
        computersCard.add(computerRows, BorderLayout.NORTH);
        computersCard.add(tableScroll, BorderLayout.CENTER);
        computersCard.add(hint("<html>On every other computer: unzip the same LTDE version (any folder), open the launcher and choose "
                + "<b>Join as an agent</b>. Press <b>Yes</b> when Windows asks for permission (firewall).</html>"),
                BorderLayout.SOUTH);

        // ---- agent mode
        agentCard.setBorder(cardBorder("2. Agent"));
        JButton startAgent = new JButton("Start agent");
        startAgent.addActionListener(e -> new Thread(this::startDaemon).start());
        JButton stopAgent = new JButton("Stop agent");
        stopAgent.addActionListener(e -> new Thread(this::stopDaemon).start());
        agentCard.add(new JLabel("<html><span style='font-size:14px'>Tell the SOC computer this address: <b>" + myIp
                + "</b> &nbsp;(" + myName + ")</span><br>Starting the agent sets up LTDE in " + MpiSetup.HOME
                + ", opens the firewall and starts the MPJ Express daemon (port " + DAEMON_PORT
                + "). The SOC computer will then start an LTDE process here when it launches.<br><b>Keep this window open</b> "
                + "(minimised is fine): closing it stops the agent, so nothing stays running in the background.</html>"), BorderLayout.NORTH);
        agentKey.setText(MpiSetup.readKey());
        agentKey.setFont(new Font(Font.MONOSPACED, Font.BOLD, 13));
        JPanel agentRows = new JPanel(new java.awt.GridLayout(2, 1));
        agentRows.add(row(new JLabel("Cluster key (shown on the SOC computer):"), agentKey));
        agentRows.add(row(startAgent, stopAgent, hint("   the agent only accepts jobs signed with this key")));
        agentCard.add(agentRows, BorderLayout.CENTER);

        // ---- start + output
        start.setFont(start.getFont().deriveFont(Font.BOLD, 15f));
        start.putClientProperty("FlatLaf.style", "background: #2563EB; foreground: #FFFFFF; borderWidth: 0");
        start.addActionListener(e -> startClicked());
        log.setEditable(false);
        log.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JPanel bottom = card("3. Start");
        bottom.setLayout(new BorderLayout(0, 8));
        bottom.add(row(start, environment), BorderLayout.NORTH);
        bottom.add(new JScrollPane(log), BorderLayout.CENTER);

        JPanel center = new JPanel();
        center.setLayout(new BoxLayout(center, BoxLayout.Y_AXIS));
        center.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        for (JPanel p : new JPanel[]{modes, computersCard, agentCard, bottom}) {
            p.setAlignmentX(Component.LEFT_ALIGNMENT);
            center.add(p);
            center.add(Box.createVerticalStrut(10));
        }
        JPanel root = new JPanel(new BorderLayout());
        root.add(header, BorderLayout.NORTH);
        root.add(center, BorderLayout.CENTER);
        setContentPane(root);

        refreshEnvironment();
        say("LTDE files: " + appJar);
        if (mpjHome == null && !Files.exists(MpiSetup.MPJ.resolve("lib").resolve("starter.jar"))) {
            say("MPJ Express was not found: it should be in the 'mpj' folder next to LTDE.jar. Unzip the complete LTDE package again.");
        }
        updateMode();
    }

    /** The line next to the Start button: where MPJ Express comes from and whether this computer's agent runs. */
    private void refreshEnvironment() {
        boolean daemon = daemonRunning("127.0.0.1");
        SwingUtilities.invokeLater(() -> environment.setText("<html>&nbsp;&nbsp;MPJ Express: "
                + (mpjHome != null ? "<b>ready</b> (" + mpjHome + ")" : "<b style='color:#DC2626'>NOT FOUND</b>")
                + "<br>&nbsp;&nbsp;This computer: " + myName + " (" + myIp + ") &middot; agent: " + (daemon ? "running" : "not running")
                + "</html>"));
    }

    /** Shows only the parts of the window that belong to the chosen mode. */
    private void updateMode() {
        computersCard.setVisible(multi.isSelected());
        agentCard.setVisible(agent.isSelected());
        start.setVisible(!agent.isSelected());
        processes.setEnabled(single.isSelected());
        revalidate();
    }

    // ------------------------------------------------------------------ starting LTDE

    /** Start button: sets up the shared LTDE folder, then starts LTDE on this PC or on several PCs (in a background thread). */
    private void startClicked() {
        if (running != null && running.isAlive()) {
            JOptionPane.showMessageDialog(this, "LTDE is already running. Close its window first (closing this launcher also stops it).");
            return;
        }
        start.setEnabled(false);
        new Thread(() -> {
            try {
                prepareWorkFolder();
                // a job ends with exit code 75 when "Restart cluster" was pressed: then it is started again
                int code;
                do {
                    if (single.isSelected()) {
                        code = launch(List.of("-np", String.valueOf(processes.getValue()), "-dev", "multicore"), List.of(), List.of(), List.of(), 1);
                    } else {
                        code = launchDistributed();
                    }
                    if (code == Main.EXIT_RESTART) say("Restarting the cluster (re-adding every agent that answers now) ...");
                } while (code == Main.EXIT_RESTART);
            } catch (Exception ex) {
                say("Could not start: " + ex.getMessage());
            } finally {
                SwingUtilities.invokeLater(() -> start.setEnabled(true));
            }
        }).start();
    }

    /**
     * Several-computers mode: opens the firewall, (re)starts this PC's daemon, keeps only the reachable agents, picks
     * the address of this PC that the agents can reach, frees the starter's port, writes machines.txt with THIS PC
     * first (so it becomes rank 0) and starts the MPI job.
     */
    private int launchDistributed() throws Exception {
        String key = socKey.getText().trim();
        if (key.isEmpty()) {
            key = Seal.newPassphrase();
            String k = key;
            SwingUtilities.invokeLater(() -> socKey.setText(k));
            say("A cluster key was created: " + key + "  - type it into the launcher of every agent, then press Start agent there.");
        }
        MpiSetup.writeKey(key);
        say("Cluster key fingerprint: " + Seal.of(key).fingerprint + " (the agents show the same fingerprint when their key is right)");
        MpiSetup.ensureFirewall(this::say);
        if (!MpiSetup.startDaemon(this::say)) {
            say("The MPJ daemon on this computer did not start. Details: " + MpiSetup.HOME.resolve("daemon.log"));
            return 1;
        }
        refreshEnvironment();
        List<String> agents = new ArrayList<>();
        List<Integer> agentRows = new ArrayList<>();
        // check every ticked computer at the same time (100 computers that do not answer would otherwise take minutes)
        Map<Integer, java.util.concurrent.Future<Boolean>> answers = new java.util.LinkedHashMap<>();
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(64);
        for (int r = 1; r < computers.getRowCount(); r++) {
            if (!(Boolean) computers.getValueAt(r, 0)) continue;
            String ip = ((String) computers.getValueAt(r, 1)).trim();
            answers.put(r, pool.submit(() -> daemonRunning(ip)));
        }
        pool.shutdown();
        for (Map.Entry<Integer, java.util.concurrent.Future<Boolean>> e : answers.entrySet()) {
            int r = e.getKey();
            String ip = ((String) computers.getValueAt(r, 1)).trim();
            boolean up;
            try {
                up = e.getValue().get();
            } catch (Exception ex) {
                up = false;
            }
            if (up) {
                agents.add(ip);
                agentRows.add(r);
                setStatus(r, "Agent ready");
            } else {
                setStatus(r, "Not reachable - skipped");
                say("Skipping " + ip + ": no agent answers there (agent not started, or blocked by a firewall).");
            }
        }
        if (agents.isEmpty()) say("No agent is reachable, so LTDE runs on this computer only.");
        String soc = MpiSetup.socAddress(agents, myIp);
        if (!soc.equals(myIp)) say("The agents reach this computer at " + soc + ", so that address is used.");
        List<String> machines = new ArrayList<>();
        machines.add(soc);                                             // first line = rank 0 = SOC server
        machines.addAll(agents);
        int per = (Integer) perComputer.getValue();
        int code = launchNetwork(machines, machines.size() * per, per, soc, List.of(), List.of());
        for (int i = 0; i < agentRows.size(); i++) setStatus(agentRows.get(i), code != NOT_JOINED ? "Joined" : "Did not join - see below");
        return code;
    }

    /** Exit code used when the job never came together. */
    static final int NOT_JOINED = -2;

    /**
     * Starts a niodev job on the given computers. Paths in the job are RELATIVE (LTDE.jar, mpj, ".") so they are valid on
     * every computer, Windows or Linux; the job is signed with the cluster key (--auth), which every agent's Guard checks.
     */
    private int launchNetwork(List<String> names, int np, int per, String soc, List<String> extraApp, List<String> jvm) throws Exception {
        int port = MpiSetup.freeStarterPort(this::say);
        List<String> machines = new ArrayList<>();          // addresses only (the starter gets a private hosts file)
        for (String m : names) {
            try {
                machines.add(java.net.InetAddress.getByName(m.trim()).getHostAddress());
            } catch (Exception e) {
                say("Cannot find the computer '" + m + "' on the network - skipped.");
            }
        }
        Path file = workDir.resolve("machines.txt");
        Files.write(file, machines);
        say("Computers: " + String.join(", ", machines) + "  ->  " + np + " MPI processes (starter port " + port + ")");
        List<String> app = new ArrayList<>(List.of("--soc=" + soc));     // --soc: see Main.fixNiodevStart
        app.addAll(extraApp);
        List<String> jvmArgs = new ArrayList<>(jvm);
        jvmArgs.addAll(List.of("-cp", "LTDE.jar"));
        Seal seal = Seal.of(MpiSetup.readKey());
        List<String> signed = new ArrayList<>(app);
        signed.add("--auth=" + seal.token(Guard.jobText(app, jvmArgs)));
        return launch(List.of("-np", String.valueOf(np), "-dev", "niodev", "-machinesfile", "machines.txt", "-wdir", "."),
                jvm, signed, machines, per);
    }

    /**
     * Runs MPJ Express's starter (what mpjrun.bat does) with LTDE.jar from the shared folder and shows its output.
     * A watchdog makes sure a job that cannot start never hangs: if not every process has joined in time, or a process
     * reports an error, the starter and everything it started are stopped and the launcher says which computer did not
     * join. When LTDE closes, agents that do not stop within 10 s are stopped too. Returns LTDE's exit code
     * ({@link Main#EXIT_RESTART} = start again), or {@link #NOT_JOINED}.
     *
     * @param machines the computers in rank order (only used to explain a failure); per = processes per computer
     */
    private int launch(List<String> mpjOptions, List<String> jvmOptions, List<String> appArgs, List<String> machines, int per) throws Exception {
        boolean network = mpjOptions.contains("niodev");
        List<String> cmd = new ArrayList<>(List.of(MpiSetup.java().toString()));
        if (network) cmd.add("-Djdk.net.hosts.file=" + MpiSetup.starterHostsFile(machines));   // no slow reverse-DNS look-ups
        cmd.addAll(List.of("-jar", MpiSetup.MPJ.resolve("lib").resolve("starter.jar").toString()));
        cmd.addAll(mpjOptions);
        if (!network) cmd.addAll(List.of("-wdir", MpiSetup.HOME.toString()));
        cmd.addAll(jvmOptions);
        cmd.addAll(List.of("-cp", network ? "LTDE.jar" : MpiSetup.JAR.toString(), "ltde.Main"));
        cmd.addAll(appArgs);
        ProcessBuilder pb = new ProcessBuilder(cmd).directory(workDir.toFile()).redirectErrorStream(true);
        pb.environment().put("MPJ_HOME", network ? "mpj" : MpiSetup.MPJ.toString());   // relative: the same on every computer
        pb.environment().put("JAVA_TOOL_OPTIONS", "-Xmx2g");
        List<String> shown = new ArrayList<>();
        for (String c : cmd) shown.add(c.startsWith("--auth=") ? "--auth=(signed token)" : c);
        say("> " + String.join(" ", shown));
        Process p = pb.start();
        running = p;
        int np = 1;
        for (int i = 0; i + 1 < mpjOptions.size(); i++) if (mpjOptions.get(i).equals("-np")) np = Integer.parseInt(mpjOptions.get(i + 1));
        long joinLimit = (JOIN_TIMEOUT_SECONDS + (long) np) * 1000L;      // more processes need longer to start
        AtomicBoolean ready = new AtomicBoolean(), stopped = new AtomicBoolean();
        int[] exitCode = {0};
        Set<Integer> startedRanks = java.util.concurrent.ConcurrentHashMap.newKeySet();
        long t0 = System.currentTimeMillis();
        Thread watchdog = new Thread(() -> {
            while (p.isAlive() && !ready.get()) {
                if (System.currentTimeMillis() - t0 > joinLimit) {
                    say("Not every process joined within " + joinLimit / 1000 + " s - stopping the job.");
                    stopped.set(true);
                    MpiSetup.killTree(p.pid());
                    break;
                }
                MpiSetup.sleep(500);
            }
        });
        watchdog.setDaemon(true);
        watchdog.start();
        int startingLines = 0;
        try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            for (String line; (line = r.readLine()) != null; ) {
                if (line.startsWith("Picked up JAVA_TOOL_OPTIONS")) continue;
                if (line.contains(MpiSetup.READY)) {
                    ready.set(true);
                    say(String.format("All %d processes joined in %.1f s%s - the LTDE window is opening on this computer.", np,
                            (System.currentTimeMillis() - t0) / 1000.0, line.contains("encrypted") ? " (traffic encrypted, key "
                                    + line.substring(line.lastIndexOf(' ') + 1) + ")" : ""));
                    continue;
                }
                if (line.startsWith(Main.EXIT_MARK)) {          // LTDE closed: agents that hang are stopped after 10 s
                    try {
                        exitCode[0] = Integer.parseInt(line.substring(Main.EXIT_MARK.length()).trim());
                    } catch (NumberFormatException ignored) { }
                    Thread cleanup = new Thread(() -> {
                        if (!p.isAlive()) return;
                        MpiSetup.sleep(10_000);
                        if (p.isAlive()) MpiSetup.killTree(p.pid());
                    });
                    cleanup.setDaemon(true);
                    cleanup.start();
                    continue;
                }
                java.util.regex.Matcher m = java.util.regex.Pattern.compile("Starting process <(\\d+)>").matcher(line);
                if (m.find()) {
                    startedRanks.add(Integer.parseInt(m.group(1)));
                    if (np > 8 && ++startingLines > 3) {           // a 100-process job: do not print 100 lines
                        if (startingLines % 25 == 0) say("... " + startingLines + " processes started");
                        continue;
                    }
                }
                if (line.startsWith("Stopping Process") && np > 8) continue;
                say(line);
                // a process failed: MPJ's starter would wait for it forever, so stop the job now
                if (!ready.get() && !stopped.get() && (line.contains("mpi.MPIException") || line.contains("UnknownHostException")
                        || line.contains("Exception in thread \"main\""))) {
                    stopped.set(true);
                    say("A process could not join the MPI job - stopping the job.");
                    MpiSetup.killTree(p.pid());
                }
            }
        }
        int exit = p.waitFor();
        if (!ready.get()) {
            explainFailure(machines, per, startedRanks);
            refreshEnvironment();
            return NOT_JOINED;
        }
        say("LTDE closed (exit code " + (exitCode[0] != 0 ? exitCode[0] : exit) + ").");
        refreshEnvironment();
        return exitCode[0];
    }

    /** After a failed start: says which computers never started their process and what usually causes it. */
    /** The reason of this computer's Guard's last refusal in the last 3 minutes, or "". */
    private static String lastLocalRefusal() {
        try {
            List<String> lines = Files.readAllLines(MpiSetup.HOME.resolve("guard.log"));
            for (int i = lines.size() - 1; i >= 0; i--) {
                String l = lines.get(i);
                int at = l.indexOf("REFUSED a job");
                if (at < 0) continue;
                java.time.LocalDateTime t = java.time.LocalDateTime.parse(l.substring(0, l.indexOf(' ')).trim());
                if (t.isBefore(java.time.LocalDateTime.now().minusMinutes(3))) return "";
                int colon = l.indexOf(": ", at);
                return colon < 0 ? l.substring(at) : l.substring(colon + 2);
            }
        } catch (Exception ignored) { }
        return "";
    }

    private void explainFailure(List<String> machines, int per, Set<Integer> startedRanks) {
        List<String> missing = new ArrayList<>();
        for (int i = 0; i < machines.size(); i++) {
            boolean any = false;
            for (int k = 0; k < per; k++) any |= startedRanks.contains(i * per + k);
            if (!any) missing.add(machines.get(i));
        }
        if (machines.isEmpty()) {
            say("LTDE did not start. See the messages above.");
        } else if (!missing.isEmpty() && !lastLocalRefusal().isEmpty()) {
            say("No LTDE process started on: " + String.join(", ", missing) + ". This computer's Guard refused the job: "
                    + lastLocalRefusal() + (lastLocalRefusal().contains("key") ? "" : " - simply press Start LTDE again."));
        } else if (!missing.isEmpty()) {
            say("No LTDE process started on: " + String.join(", ", missing) + ". Most often its CLUSTER KEY is different (its "
                    + MpiSetup.HOME.resolve("guard.log") + " then says REFUSED). Otherwise open the launcher of the SAME "
                    + "LTDE version there and press 'Start agent' again (it sets up " + MpiSetup.HOME + "); details are in its "
                    + MpiSetup.HOME.resolve("daemon.log") + ".");
        } else {
            say("If an agent's " + MpiSetup.HOME.resolve("guard.log") + " says REFUSED, its cluster key differs from this computer's key.");
            say("Every process started, but they could not connect to each other. The computers must reach each other on "
                    + "TCP ports 25000-40100: press 'Start agent' on every agent and accept the Windows permission question "
                    + "(it opens the firewall), and check that they are on a network that allows it.");
        }
        say("The job was stopped and cleaned up - you can press Start LTDE again.");
    }

    /** Sets up the shared folder (MPJ Express + LTDE.jar) and copies the real sample logs there (LTDE writes its timing logs there too). */
    private void prepareWorkFolder() throws Exception {
        MpiSetup.install(appJar, this::say);
        Path samples = appJar.getParent().resolve("real_samples");
        if (!Files.isDirectory(samples)) samples = appJar.getParent().getParent().resolve("real_samples");
        Path target = workDir.resolve("real_samples");
        if (Files.isDirectory(samples) && !Files.isDirectory(target)) {
            Files.createDirectories(target);
            try (Stream<Path> s = Files.list(samples)) {
                for (Path f : s.toList()) Files.copy(f, target.resolve(f.getFileName()));
            }
        }
        // saved speed tests of older versions (they used Documents\LTDE) are kept
        Path oldLogs = Path.of(System.getProperty("user.home"), "Documents", "LTDE", "timing_logs");
        Path newLogs = workDir.resolve("timing_logs");
        if (Files.isDirectory(oldLogs) && !Files.isDirectory(newLogs)) {
            Files.createDirectories(newLogs);
            try (Stream<Path> s = Files.list(oldLogs)) {
                for (Path f : s.toList()) Files.copy(f, newLogs.resolve(f.getFileName()));
            }
        }
    }

    // ------------------------------------------------------------------ computers and the MPJ daemon

    /** The x.y.z. prefixes of every network this PC is on: the LAN, but also virtual switches (Hyper-V, VMware, VirtualBox). */
    private static List<String> localPrefixes(Set<String> ownAddresses) {
        Set<String> prefixes = new java.util.LinkedHashSet<>();
        try {
            for (java.net.NetworkInterface ni : java.util.Collections.list(java.net.NetworkInterface.getNetworkInterfaces())) {
                if (!ni.isUp() || ni.isLoopback()) continue;
                for (InetAddress a : java.util.Collections.list(ni.getInetAddresses())) {
                    if (a instanceof java.net.Inet4Address && a.isSiteLocalAddress()) {
                        String ip = a.getHostAddress();
                        ownAddresses.add(ip);
                        prefixes.add(ip.substring(0, ip.lastIndexOf('.') + 1));
                    }
                }
            }
        } catch (Exception ignored) { }
        return new ArrayList<>(prefixes);
    }

    /** Looks at every address (x.y.z.1 - 254) of every network of this PC for a running MPJ daemon, 64 at a time. */
    private void findComputers() {
        Set<String> own = new java.util.HashSet<>();
        List<String> prefixes = localPrefixes(own);
        say("Searching " + String.join("*, ", prefixes) + "* for computers running the LTDE agent...");
        new Thread(() -> {
            ExecutorService pool = Executors.newFixedThreadPool(64);
            List<String> found = java.util.Collections.synchronizedList(new ArrayList<>());
            for (String prefix : prefixes) {
                for (int i = 1; i <= 254; i++) {
                    String ip = prefix + i;
                    if (own.contains(ip)) continue;
                    pool.submit(() -> {
                        if (daemonRunning(ip)) found.add(ip);
                    });
                }
            }
            pool.shutdown();
            try {
                pool.awaitTermination(30, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) { }
            for (String ip : found) {
                String name;
                try {
                    name = InetAddress.getByName(ip).getHostName();
                } catch (Exception e) {
                    name = "?";
                }
                String n = name;
                SwingUtilities.invokeLater(() -> {
                    if (!contains(ip)) computers.addRow(new Object[]{true, ip, n, "Agent ready"});
                });
            }
            say(found.isEmpty() ? "No agents found. Start 'Join as an agent' on the other computers, or add their IP by hand."
                    : "Found " + found.size() + " computer(s) with the agent running.");
        }).start();
    }

    /** Asks for an IP address and adds that computer to the table. */
    private void addComputer() {
        String ip = JOptionPane.showInputDialog(this, "IP address of the other computer (shown in its launcher):");
        if (ip == null || ip.isBlank() || contains(ip.trim())) return;
        computers.addRow(new Object[]{true, ip.trim(), "", "Not checked"});
        checkComputers();
    }

    /** Checks every computer in the table for a running agent (MPJ daemon) and shows the result. */
    private void checkComputers() {
        new Thread(() -> {
            for (int r = 1; r < computers.getRowCount(); r++) {
                String ip = (String) computers.getValueAt(r, 1);
                setStatus(r, daemonRunning(ip) ? "Agent ready" : "Not reachable (agent not started or firewall)");
            }
        }).start();
    }

    /** True if that IP address is already in the table. */
    private boolean contains(String ip) {
        for (int r = 0; r < computers.getRowCount(); r++) if (ip.equals(computers.getValueAt(r, 1))) return true;
        return false;
    }

    /** Sets the Status cell of a table row (on the Swing thread, so it is safe from any thread). */
    private void setStatus(int row, String text) {
        SwingUtilities.invokeLater(() -> {
            if (row < computers.getRowCount()) computers.setValueAt(text, row, 3);
        });
    }

    /** True if an MPJ daemon answers on that computer. */
    static boolean daemonRunning(String host) {
        return MpiSetup.daemonRunning(host);
    }

    /** Agent mode: sets up the shared folder, opens the firewall and (re)starts the MPJ daemon from it. */
    private void startDaemon() {
        try {
            String key = agentKey.getText().trim();
            if (key.isEmpty()) {
                say("Enter the cluster key shown in the SOC computer's launcher first.");
                return;
            }
            MpiSetup.install(appJar, this::say);
            MpiSetup.writeKey(key);
            say("Cluster key saved (fingerprint " + Seal.of(key).fingerprint + " - it must match the SOC computer's).");
            MpiSetup.ensureFirewall(this::say);
            say("Starting the agent (MPJ daemon)...");
            boolean ok = MpiSetup.startDaemon(this::say);
            say(ok ? "Agent running. Give this address to the SOC computer: " + myIp + "  (keep this launcher open - closing it stops the agent)"
                    : "The agent did not start. Details: " + MpiSetup.HOME.resolve("daemon.log"));
        } catch (Exception e) {
            say("Could not start the agent: " + e.getMessage());
        }
        refreshEnvironment();
    }

    /** Stops the MPJ Express daemon on this computer. */
    private void stopDaemon() {
        MpiSetup.stopDaemon();
        say("Agent stopped.");
        refreshEnvironment();
    }

    // ------------------------------------------------------------------ helpers

    /** The jar this launcher was started from (it also contains the MPI program). */
    static Path findAppJar() {
        try {
            Path p = Path.of(Launcher.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            if (Files.isRegularFile(p)) return p.toAbsolutePath();
        } catch (Exception ignored) { }
        return Path.of("dist", "LTDE.jar").toAbsolutePath();
    }

    /** The name of this computer. */
    private static String hostName() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            return "this computer";
        }
    }

    /** Adds a line to the output area at the bottom of the launcher. */
    private void say(String s) {
        SwingUtilities.invokeLater(() -> {
            log.append(s + "\n");
            log.setCaretPosition(log.getDocument().getLength());
        });
    }

    /** Waits a little (used while waiting for the daemon to start). */
    private static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException ignored) { }
    }

    /** A panel with a titled border (one numbered section of the window). */
    private static JPanel card(String title) {
        JPanel p = new JPanel();
        p.setBorder(cardBorder(title));
        return p;
    }

    /** The titled border used by the numbered sections. */
    private static javax.swing.border.Border cardBorder(String title) {
        return BorderFactory.createCompoundBorder(BorderFactory.createTitledBorder(title), BorderFactory.createEmptyBorder(6, 8, 8, 8));
    }

    /** A grey help text. */
    private static JLabel hint(String s) {
        JLabel l = new JLabel(s);
        l.setForeground(new Color(0x64748B));
        return l;
    }

    /** Puts components next to each other in one left-aligned row. */
    private static JPanel row(Component... cs) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        p.setAlignmentX(Component.LEFT_ALIGNMENT);
        for (Component c : cs) p.add(c);
        return p;
    }
}
