package ltde;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JRootPane;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.event.MouseAdapter;
import java.awt.geom.Area;
import java.awt.geom.RoundRectangle2D;
import java.util.List;
import java.util.prefs.Preferences;

/**
 * Guided tour shown on the first launch (and from the Tutorial button). It darkens the window, highlights one
 * control at a time and explains it. Controls are found by their name ("tut.*").
 * Keys: Right / Enter = next, Left = back, Esc = close.
 */
final class Tutorial extends JComponent {
    private record Step(int tab, String target, String title, String text) {}

    private static final Preferences PREFS = Preferences.userRoot().node("ltde");
    private static final int TEXT_WIDTH = 400;

    private final SocWindow window;
    private final JRootPane root;
    private final List<Step> steps;
    private final JPanel bubble = new JPanel(new BorderLayout(0, 10));
    private final JLabel title = new JLabel(), body = new JLabel(), counter = new JLabel();
    private final JButton back = new JButton("Back"), next = new JButton("Next");
    private int index;
    private Rectangle hole;

    /** True until the tour has been closed once on this PC (remembered with Java Preferences). */
    static boolean firstLaunch() {
        return !PREFS.getBoolean("tutorialDone", false);
    }

    /** Starts the tour: puts the overlay on top of the window as its glass pane and shows step 1. */
    static void start(SocWindow w) {
        Tutorial t = new Tutorial(w);
        w.getRootPane().setGlassPane(t);
        t.setVisible(true);
        t.show(0);
    }

    /** Builds the explanation bubble (title, text, Close / Back / Next) and the keyboard shortcuts. */
    private Tutorial(SocWindow window) {
        this.window = window;
        this.root = window.getRootPane();
        this.steps = steps(window);
        setLayout(null);
        addMouseListener(new MouseAdapter() { });          // block clicks on the window behind the tour

        bubble.setBackground(UIManager.getColor("Panel.background"));
        bubble.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(new Color(0x2563EB), 2),
                BorderFactory.createEmptyBorder(14, 16, 12, 16)));
        title.setFont(title.getFont().deriveFont(Font.BOLD, 16f));
        counter.setForeground(Color.GRAY);
        JButton close = new JButton("Close tour");
        close.addActionListener(e -> close());
        back.addActionListener(e -> show(index - 1));
        next.addActionListener(e -> { if (index == steps.size() - 1) close(); else show(index + 1); });
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        buttons.setOpaque(false);
        buttons.add(close);
        buttons.add(back);
        buttons.add(next);
        JPanel south = new JPanel(new BorderLayout());
        south.setOpaque(false);
        south.add(counter, BorderLayout.WEST);
        south.add(buttons, BorderLayout.EAST);
        bubble.add(title, BorderLayout.NORTH);
        bubble.add(body, BorderLayout.CENTER);
        bubble.add(south, BorderLayout.SOUTH);
        add(bubble);

        key("RIGHT", () -> next.doClick());
        key("ENTER", () -> next.doClick());
        key("LEFT", () -> { if (index > 0) show(index - 1); });
        key("ESCAPE", this::close);
    }

    /** Binds a key (for example RIGHT or ESCAPE) to an action while the tour is visible. */
    private void key(String k, Runnable r) {
        root.registerKeyboardAction(e -> { if (isVisible()) r.run(); }, KeyStroke.getKeyStroke(k), JComponent.WHEN_IN_FOCUSED_WINDOW);
    }

    /** Shows step i: switches to its tab, sets the text and lets place() position the bubble. */
    private void show(int i) {
        index = Math.max(0, Math.min(steps.size() - 1, i));
        Step s = steps.get(index);
        if (s.tab() >= 0) window.tabs.setSelectedIndex(s.tab());
        title.setText(s.title());
        body.setText("<html>" + s.text() + "</html>");
        // Swing does not wrap HTML to a width by itself: measure the text at a fixed width
        javax.swing.text.View v = (javax.swing.text.View) body.getClientProperty(javax.swing.plaf.basic.BasicHTML.propertyKey);
        if (v != null) {
            v.setSize(TEXT_WIDTH, 0);
            body.setPreferredSize(new Dimension(TEXT_WIDTH, (int) Math.ceil(v.getPreferredSpan(javax.swing.text.View.Y_AXIS)) + 4));
        }
        counter.setText("Step " + (index + 1) + " of " + steps.size());
        back.setEnabled(index > 0);
        next.setText(index == steps.size() - 1 ? "Finish" : "Next");
        SwingUtilities.invokeLater(this::place);              // wait until the tab switch is laid out
    }

    /** Highlights the target control and puts the explanation next to it, inside the window. */
    private void place() {
        Step s = steps.get(index);
        Component c = s.target() == null ? null : find(root.getContentPane(), s.target());
        hole = null;
        if (c != null && c.isShowing()) {
            hole = SwingUtilities.convertRectangle(c.getParent(), c.getBounds(), this);
            hole.grow(6, 6);
        }
        Dimension d = bubble.getPreferredSize();
        int w = getWidth(), h = getHeight(), gap = 14, x, y;
        if (hole == null) { x = (w - d.width) / 2; y = (h - d.height) / 2; }
        else if (hole.y + hole.height + gap + d.height <= h) { x = hole.x; y = hole.y + hole.height + gap; }   // below
        else if (hole.x + hole.width + gap + d.width <= w) { x = hole.x + hole.width + gap; y = hole.y; }     // right
        else if (hole.x - gap - d.width >= 0) { x = hole.x - gap - d.width; y = hole.y; }                      // left
        else { x = hole.x + 20; y = Math.max(10, hole.y - gap - d.height); }                                   // above
        bubble.setBounds(Math.max(10, Math.min(x, w - d.width - 10)), Math.max(10, Math.min(y, h - d.height - 10)), d.width, d.height);
        revalidate();
        repaint();
    }

    /** Searches the window for the component with that name (for example "tut.live"). */
    private static Component find(Container c, String name) {
        for (Component x : c.getComponents()) {
            if (name.equals(x.getName())) return x;
            if (x instanceof Container k) {
                Component r = find(k, name);
                if (r != null) return r;
            }
        }
        return null;
    }

    /** Ends the tour, removes the keyboard shortcuts and remembers that the tour was shown. */
    private void close() {
        setVisible(false);
        for (String k : new String[]{"RIGHT", "ENTER", "LEFT", "ESCAPE"}) root.unregisterKeyboardAction(KeyStroke.getKeyStroke(k));
        PREFS.putBoolean("tutorialDone", true);
        window.tabs.setSelectedIndex(0);
    }

    @Override
    protected void paintComponent(Graphics g0) {
        Graphics2D g = (Graphics2D) g0.create();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        Area shade = new Area(new Rectangle(0, 0, getWidth(), getHeight()));
        RoundRectangle2D spot = hole == null ? null : new RoundRectangle2D.Double(hole.x, hole.y, hole.width, hole.height, 14, 14);
        if (spot != null) shade.subtract(new Area(spot));
        g.setColor(new Color(15, 23, 42, 165));
        g.fill(shade);
        if (spot != null) {
            g.setColor(new Color(0x60A5FA));
            g.setStroke(new BasicStroke(3f));
            g.draw(spot);
        }
        g.dispose();
    }

    /** The 10 steps of the tour: tab, control to highlight, title and text. */
    private static List<Step> steps(SocWindow w) {
        int n = w.cluster.size;
        return List.of(
                new Step(0, null, "Welcome to LTDE",
                        "LTDE collects the <b>real logs</b> of one or more computers, shows them in one place and warns you about attacks "
                                + "- like a small security operations centre (SOC).<br><br>It runs as <b>" + n + " MPI process(es)</b>: "
                                + "this window is <b>rank 0</b> (the SOC server), every other computer runs an agent.<br><br>"
                                + "Use <b>Next</b> or the arrow keys. <b>Esc</b> closes the tour."),
                new Step(0, "tut.overview", "Overview",
                        "Are we OK, and what should I do first? The <b>security status</b> sums it up, <b>Needs your attention</b> lists "
                                + "the open alerts with the highest risk first (click one to open it), and the charts show which attack stages "
                                + "(MITRE ATT&amp;CK) were seen and which devices are targeted most.<br><br><b>Create incident report</b> writes "
                                + "a report you can print or hand in."),
                new Step(0, "tut.live", "Live monitoring",
                        "Every " + SocWindow.liveSeconds + " seconds LTDE asks the devices for their <b>new</b> logs "
                                + "(one MPI round: Bcast the order, every device reads its logs, Gather the results). Change how often with "
                                + "<b>Update every</b> - 15 to 30 s keeps the load very low.<br><br>"
                                + "<b>Pause live</b> freezes the view. While paused, <b>Refresh</b> fetches the newest logs once."),
                new Step(1, "tut.devices", "Devices",
                        "Every computer in the MPI job is listed here. <b>Tick the devices you want to watch</b> - one, a few or all. "
                                + "Only ticked devices are asked for logs and shown on the other tabs."),
                new Step(2, "tut.logfilters", "Logs",
                        "The real log lines, newest first: Windows System, Application, Security, Defender, PowerShell, Task Scheduler, "
                                + "Firewall, Remote Desktop and any file you put in the <b>watch</b> folder.<br><br>Pick one device, a level, or search for any text. "
                                + "<b>Double-click</b> a line for all its properties: what the event means, every field, the full text "
                                + "and the alerts it caused."),
                new Step(3, "tut.alerts", "Alerts",
                        "Threats LTDE found, such as malware detected by Defender, antivirus switched off, a cleared log, a new admin user, "
                                + "SQL injection or password guessing (counted over <b>all</b> devices).<br><br><b>Severity</b> = how dangerous this "
                                + "kind of threat is; <b>risk</b> = how urgent this case is. <b>Double-click</b> an alert for the MITRE ATT&amp;CK "
                                + "technique, what to do now, how to prevent it, the evidence logs and response actions (block, disable, isolate). "
                                + "When you have dealt with it, press <b>Mark as handled</b>."),
                new Step(-1, "tut.import", "Import logs",
                        "Analyse any log file - for example a web server log, a Linux log, or a JSON file exported from LTDE on another "
                                + "computer. The file is <b>split between all MPI processes</b> and its logs and alerts appear as a new device."),
                new Step(-1, "tut.export", "Export",
                        "Save the logs or alerts of the ticked devices as CSV (opens in Excel) or as JSON, which can be imported again."),
                new Step(4, "tut.speedrun", "Speed Test (MPI)",
                        "The proof that sharing the work makes LTDE faster. One click splits a big real log file between 1.." + n
                                + " MPI processes with different numbers of threads, and compares each run with 1 process &times; 1 thread: "
                                + "speed-up, efficiency and Amdahl's law. It also checks every run finds exactly the same things."),
                new Step(-1, "tut.tutorial", "That's it!",
                        "You can open this tour again any time with the <b>Tutorial</b> button.<br><br>To connect more computers, use the "
                                + "<b>LTDE Launcher</b>: choose <i>Join as an agent</i> on the other computers and <i>Several computers</i> here."));
    }
}
