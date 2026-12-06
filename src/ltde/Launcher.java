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
    static final int DAEMON_PORT = 40055;      // port of the MPJ Express daemon (conf/mpjexpress.conf)
    static final String FULL_NAME = "High-Performance Multi-Threaded Log Parsing and Threat Detection Engine";

    private final Path mpjHome = findMpjHome();
    private final Path appJar = findAppJar();
    private final Path workDir = Path.of(System.getProperty("user.home"), "Documents", "LTDE");
    private final String myIp = DeviceInfo.lanAddress();
    private final String myName = hostName();

    private final JRadioButton single = new JRadioButton("This computer only", true);
    private final JRadioButton multi = new JRadioButton("Several computers (distributed)");
    private final JRadioButton agent = new JRadioButton("Join as an agent (let the SOC computer use this PC)");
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
    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            FlatLightLaf.setup();
            new Launcher().setVisible(true);
        });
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
                + "<li>Install Java and MPJ Express on every computer.</li>"
                + "<li>Unzip LTDE into the <b>same folder</b> on every computer (for example C:\\LTDE).</li>"
                + "<li>On every <b>other</b> computer: open this launcher, choose <i>Join as an agent</i>, press <i>Start agent</i>. "
                + "If Windows Firewall asks about Java, press <i>Allow</i>.</li>"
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
        computersCard.add(row(find, add, remove, check, new JLabel("   Processes per computer:"), perComputer), BorderLayout.NORTH);
        computersCard.add(tableScroll, BorderLayout.CENTER);
        Path folder = appJar.getParent().getFileName().toString().equals("app") ? appJar.getParent().getParent() : appJar.getParent();
        computersCard.add(hint("<html>On every other computer: unzip LTDE into <b>the same folder as here</b> (" + folder
                + "), open the launcher and choose <b>Join as an agent</b>. Allow Java through the Windows Firewall when asked.</html>"),
                BorderLayout.SOUTH);

        // ---- agent mode
        agentCard.setBorder(cardBorder("2. Agent"));
        JButton startAgent = new JButton("Start agent");
        startAgent.addActionListener(e -> new Thread(this::startDaemon).start());
        JButton stopAgent = new JButton("Stop agent");
        stopAgent.addActionListener(e -> new Thread(this::stopDaemon).start());
        agentCard.add(new JLabel("<html><span style='font-size:14px'>Tell the SOC computer this address: <b>" + myIp
                + "</b> &nbsp;(" + myName + ")</span><br>Starting the agent starts the MPJ Express daemon (port " + DAEMON_PORT
                + "). The SOC computer will then start an LTDE process here when it launches.</html>"), BorderLayout.NORTH);
        agentCard.add(row(startAgent, stopAgent), BorderLayout.CENTER);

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

        environment.setText("<html>&nbsp;&nbsp;MPJ Express: " + (mpjHome != null ? "<b>found</b> (" + mpjHome + ")" : "<b style='color:#DC2626'>NOT FOUND</b>")
                + "<br>&nbsp;&nbsp;This computer: " + myName + " (" + myIp + ") &middot; agent: " + (daemonRunning("127.0.0.1") ? "running" : "not running")
                + "</html>");
        say("LTDE files: " + appJar);
        if (mpjHome == null) say("Install MPJ Express (e.g. into C:\\mpj-v0_44) and set MPJ_HOME, then restart the launcher.");
        updateMode();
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

    /** Start button: checks that MPJ Express was found, then starts LTDE on this PC or on several PCs (in a background thread). */
    private void startClicked() {
        if (running != null && running.isAlive()) {
            JOptionPane.showMessageDialog(this, "LTDE is already running. Close its window first.");
            return;
        }
        if (mpjHome == null) {
            JOptionPane.showMessageDialog(this, "MPJ Express was not found. Install it and set MPJ_HOME.");
            return;
        }
        new Thread(() -> {
            try {
                prepareWorkFolder();
                if (single.isSelected()) {
                    launch(List.of("-np", String.valueOf(processes.getValue()), "-dev", "multicore"));
                } else {
                    launchDistributed();
                }
            } catch (Exception ex) {
                say("Could not start: " + ex.getMessage());
            }
        }).start();
    }

    /** Several-computers mode: makes sure this PC's daemon runs, keeps only the reachable agents, writes machines.txt with THIS PC first (so it becomes rank 0) and starts the MPI job. */
    private void launchDistributed() throws Exception {
        if (!daemonRunning("127.0.0.1")) startDaemon();              // this PC needs a daemon too
        List<String> machines = new ArrayList<>();
        machines.add(myIp);                                            // first line = rank 0 = SOC server
        for (int r = 1; r < computers.getRowCount(); r++) {
            if (!(Boolean) computers.getValueAt(r, 0)) continue;
            String ip = (String) computers.getValueAt(r, 1);
            if (daemonRunning(ip)) {
                machines.add(ip);
                setStatus(r, "Agent ready");
            } else {
                setStatus(r, "Not reachable - skipped");
                say("Skipping " + ip + ": no agent running there.");
            }
        }
        Path file = workDir.resolve("machines.txt");
        Files.write(file, machines);
        int np = machines.size() * (Integer) perComputer.getValue();
        say("Computers: " + String.join(", ", machines) + "  ->  " + np + " MPI processes");
        launch(List.of("-np", String.valueOf(np), "-dev", "niodev", "-machinesfile", file.toString()));
    }

    /** Runs MPJ Express's starter (what mpjrun.bat does) with our jar, and shows its output. */
    private void launch(List<String> mpjOptions) throws Exception {
        List<String> cmd = new ArrayList<>(List.of("java", "-jar", mpjHome.resolve("lib").resolve("starter.jar").toString()));
        cmd.addAll(mpjOptions);
        cmd.addAll(List.of("-cp", appJar.toString(), "ltde.Main"));
        ProcessBuilder pb = new ProcessBuilder(cmd).directory(workDir.toFile()).redirectErrorStream(true);
        pb.environment().put("MPJ_HOME", mpjHome.toString());
        pb.environment().put("JAVA_TOOL_OPTIONS", "-Xmx2g");
        say("> " + String.join(" ", cmd));
        running = pb.start();
        SwingUtilities.invokeLater(() -> start.setEnabled(false));
        try (BufferedReader r = new BufferedReader(new InputStreamReader(running.getInputStream()))) {
            for (String line; (line = r.readLine()) != null; ) if (!line.startsWith("Picked up JAVA_TOOL_OPTIONS")) say(line);
        }
        say("LTDE closed (exit code " + running.waitFor() + ").");
        SwingUtilities.invokeLater(() -> start.setEnabled(true));
    }

    /** Creates Documents\LTDE and copies the real sample logs there (LTDE writes its timing logs there too). */
    private void prepareWorkFolder() throws Exception {
        Files.createDirectories(workDir);
        Path samples = appJar.getParent().resolve("real_samples");
        if (!Files.isDirectory(samples)) samples = appJar.getParent().getParent().resolve("real_samples");
        Path target = workDir.resolve("real_samples");
        if (Files.isDirectory(samples) && !Files.isDirectory(target)) {
            Files.createDirectories(target);
            try (Stream<Path> s = Files.list(samples)) {
                for (Path f : s.toList()) Files.copy(f, target.resolve(f.getFileName()));
            }
        }
    }

    // ------------------------------------------------------------------ computers and the MPJ daemon

    /** Looks at every address of this PC's network (x.x.x.1 - 254) for a running MPJ daemon, 64 at a time. */
    private void findComputers() {
        String prefix = myIp.substring(0, myIp.lastIndexOf('.') + 1);
        say("Searching " + prefix + "1-254 for computers running the LTDE agent...");
        new Thread(() -> {
            ExecutorService pool = Executors.newFixedThreadPool(64);
            List<String> found = java.util.Collections.synchronizedList(new ArrayList<>());
            for (int i = 1; i <= 254; i++) {
                String ip = prefix + i;
                if (ip.equals(myIp)) continue;
                pool.submit(() -> {
                    if (daemonRunning(ip)) found.add(ip);
                });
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
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, DAEMON_PORT), 500);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** Agent mode: starts the MPJ Express daemon and waits until it answers on its port. */
    private void startDaemon() {
        if (daemonRunning("127.0.0.1")) {
            say("The agent (MPJ daemon) is already running on this computer. Address: " + myIp);
            return;
        }
        say("Starting the agent (MPJ daemon)...");
        runMpjDaemon("-boot");
        for (int i = 0; i < 20 && !daemonRunning("127.0.0.1"); i++) sleep(500);
        say(daemonRunning("127.0.0.1") ? "Agent running. Give this address to the SOC computer: " + myIp
                : "The agent did not start. Check that MPJ_HOME is correct.");
    }

    /** Stops the MPJ Express daemon on this computer. */
    private void stopDaemon() {
        runMpjDaemon("-halt");
        say("Agent stopped.");
    }

    /** Runs MPJ Express's mpjdaemon.bat with -boot (start) or -halt (stop). */
    private void runMpjDaemon(String option) {
        if (mpjHome == null) {
            say("MPJ Express not found.");
            return;
        }
        try {
            ProcessBuilder pb = new ProcessBuilder("cmd", "/c", mpjHome.resolve("bin").resolve("mpjdaemon.bat").toString(), option);
            pb.environment().put("MPJ_HOME", mpjHome.toString());
            pb.redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start().waitFor(30, TimeUnit.SECONDS);
        } catch (Exception e) {
            say("Could not run the MPJ daemon: " + e.getMessage());
        }
    }

    // ------------------------------------------------------------------ helpers

    /** MPJ_HOME, or a folder like C:\mpj-v0_44 that contains lib\starter.jar. */
    static Path findMpjHome() {
        String env = System.getenv("MPJ_HOME");
        if (env != null && Files.exists(Path.of(env, "lib", "starter.jar"))) return Path.of(env);
        for (Path root : new Path[]{Path.of("C:\\"), Path.of(System.getProperty("user.home"))}) {
            try (Stream<Path> s = Files.list(root)) {
                for (Path p : s.toList()) {
                    if (p.getFileName().toString().toLowerCase().startsWith("mpj") && Files.exists(p.resolve("lib").resolve("starter.jar"))) return p;
                }
            } catch (Exception ignored) { }
        }
        return null;
    }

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
