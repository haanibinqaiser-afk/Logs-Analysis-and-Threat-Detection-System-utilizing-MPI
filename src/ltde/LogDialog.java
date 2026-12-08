package ltde;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.List;

/**
 * Properties of one log entry (double-click in the Logs tab or on an evidence line of an alert): every general field,
 * what the event means, all its data fields one per row, the complete text, and the alerts it caused.
 */
class LogDialog extends JDialog {
    private final SocWindow window;
    private final LogEvent ev;
    private final JTabbedPane tabs = new JTabbedPane();
    private final JLabel header = new JLabel();

    static void show(SocWindow window, LogEvent ev) {
        new LogDialog(window, ev).setVisible(true);
    }

    private LogDialog(SocWindow window, LogEvent ev) {
        super(window, "Log properties - " + ev.device + " " + ev.source + " " + ev.eventId, false);
        this.window = window;
        this.ev = ev;
        header.setBorder(BorderFactory.createEmptyBorder(12, 14, 8, 14));
        add(header, BorderLayout.NORTH);
        add(tabs, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 8));
        JButton copy = new JButton("Copy all");
        copy.addActionListener(e -> {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(asText()), null);
            window.setStatus("Log copied to the clipboard");
        });
        JButton close = new JButton("Close");
        close.addActionListener(e -> dispose());
        buttons.add(copy);
        buttons.add(close);
        add(buttons, BorderLayout.SOUTH);
        getRootPane().registerKeyboardAction(e -> dispose(), javax.swing.KeyStroke.getKeyStroke("ESCAPE"),
                javax.swing.JComponent.WHEN_IN_FOCUSED_WINDOW);
        build();
        if (ev.raw) {                     // loaded in Windows' fast raw format: fetch the readable text, then show again
            window.render(ev, () -> SwingUtilities.invokeLater(this::build));
        }
        setSize(new Dimension(900, 640));
        setLocationRelativeTo(window);
    }

    private void build() {
        int keep = Math.max(0, tabs.getSelectedIndex());
        tabs.removeAll();
        String meaning = EventInfo.meaning(ev);
        String color = AlertDialog.hex(LogsPanel.color(ev.level));
        header.setText("<html><span style='font-size:15pt'><b>" + AlertDialog.esc(ev.source) + (ev.eventId.isEmpty() ? "" : " &middot; event " + AlertDialog.esc(ev.eventId))
                + "</b></span> &nbsp;<span style='color:" + color + "'><b>" + ev.level + "</b></span><br>"
                + (meaning.isEmpty() ? "" : AlertDialog.esc(meaning) + "<br>")
                + "<span style='color:#808a99'>" + AlertDialog.esc(ev.device) + " &middot; " + SocWindow.time(ev.time) + "</span></html>");

        // 1. general
        List<String[]> general = new ArrayList<>();
        general.add(new String[]{"Time", SocWindow.time(ev.time)});
        general.add(new String[]{"Device", ev.device});
        general.add(new String[]{"Log", ev.channel != null ? ev.channel : ev.source});
        general.add(new String[]{"Source", ev.source});
        general.add(new String[]{"Kind of log", switch (String.valueOf(ev.format)) {
            case "windows" -> "Windows event log";
            case "syslog" -> "Linux system log (syslog)";
            case "web" -> "Web server access log";
            case "json" -> "JSON application log";
            default -> "Text log";
        }});
        general.add(new String[]{"web".equals(ev.format) ? "HTTP status" : "Windows".equalsIgnoreCase(ev.format) || "windows".equals(ev.format) ? "Event ID" : "Program / ID", ev.eventId});
        general.add(new String[]{"What it means", meaning.isEmpty() ? "-" : meaning});
        general.add(new String[]{"Level", ev.level.toString()});
        general.add(new String[]{"User", ev.user == null ? "-" : ev.user});
        general.add(new String[]{"Network address", ev.ip == null ? "-" : ev.ip + (Risk.isPublicIp(ev.ip) ? "  (internet address)" : "  (internal / local address)")});
        if (ev.recordId > 0) general.add(new String[]{"Record number", String.valueOf(ev.recordId)});
        if (ev.tag != null) general.add(new String[]{"Used by correlation as", switch (ev.tag) {
            case "auth_fail" -> "failed sign-in";
            case "auth_ok" -> "successful sign-in";
            case "auth_ok_remote" -> "successful remote sign-in";
            default -> ev.tag;
        }});
        tabs.addTab("General", table(general));

        // 2. event data
        List<String[]> fields = EventInfo.fields(ev.message);
        if (!fields.isEmpty()) {
            tabs.addTab("Event data (" + fields.size() + ")", table(fields));
        } else {
            JLabel none = new JLabel(ev.raw ? "Loading Windows' readable text..." : "This log line has no separate fields - see Full text.");
            none.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));
            none.setVerticalAlignment(JLabel.TOP);
            tabs.addTab("Event data", none);
        }

        // 3. full text
        JTextArea text = new JTextArea(ev.message);
        text.setEditable(false);
        text.setLineWrap(true);
        text.setWrapStyleWord(true);
        text.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        text.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        tabs.addTab("Full text", new JScrollPane(text));

        // 4. alerts caused by this log
        List<Alert> alerts = window.store.alertsFor(ev);
        DefaultTableModel am = new DefaultTableModel(new String[]{"Severity", "Alert", "ATT&CK", "Time"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        for (Alert a : alerts) am.addRow(new Object[]{a.severity, a.title, a.techniqueLabel(), SocWindow.time(a.time)});
        JTable at = new JTable(am);
        at.setRowHeight(24);
        at.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                int r = at.getSelectedRow();
                if (e.getClickCount() == 2 && r >= 0) AlertDialog.show(window, alerts.get(r));
            }
        });
        JPanel ap = new JPanel(new BorderLayout());
        JLabel hint = new JLabel(alerts.isEmpty() ? "No alert was raised by this log line." : "Double-click an alert to open it.");
        hint.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));
        ap.add(hint, BorderLayout.NORTH);
        ap.add(new JScrollPane(at), BorderLayout.CENTER);
        tabs.addTab("Alerts (" + alerts.size() + ")", ap);
        if (!alerts.isEmpty()) tabs.setForegroundAt(3, new Color(0xDC2626));
        tabs.setSelectedIndex(Math.min(keep, tabs.getTabCount() - 1));
    }

    /** A two-column, read-only property table (Property / Value). */
    private static JScrollPane table(List<String[]> rows) {
        DefaultTableModel m = new DefaultTableModel(new String[]{"Property", "Value"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        for (String[] r : rows) m.addRow(new Object[]{r[0], r[1]});
        JTable t = new JTable(m) {
            @Override public String getToolTipText(MouseEvent e) {          // long values: hover to read all of it
                int r = rowAtPoint(e.getPoint()), c = columnAtPoint(e.getPoint());
                if (r < 0 || c < 0) return null;
                String v = String.valueOf(getValueAt(r, c));
                return "<html><body style='width:520px'>" + AlertDialog.esc(v) + "</body></html>";
            }
        };
        t.setRowHeight(24);
        t.getColumnModel().getColumn(0).setPreferredWidth(230);
        t.getColumnModel().getColumn(1).setPreferredWidth(620);
        return new JScrollPane(t);
    }

    private String asText() {
        StringBuilder sb = new StringBuilder();
        sb.append("Time: ").append(SocWindow.time(ev.time)).append("\nDevice: ").append(ev.device).append("\nLog: ").append(ev.source)
                .append("\nEvent: ").append(ev.eventId).append("  ").append(EventInfo.meaning(ev)).append("\nLevel: ").append(ev.level)
                .append("\nUser: ").append(ev.user == null ? "-" : ev.user).append("\nAddress: ").append(ev.ip == null ? "-" : ev.ip).append("\n\n");
        for (String[] f : EventInfo.fields(ev.message)) sb.append(f[0]).append(": ").append(f[1]).append('\n');
        return sb.append("\n").append(ev.message).toString();
    }
}
