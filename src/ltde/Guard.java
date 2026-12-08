package ltde;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * The agent's gatekeeper. MPJ Express's daemon starts ANY Java program that anybody on the network sends it (it has no
 * security at all). So on every computer the real daemon only listens on an internal port that the firewall blocks
 * from outside, and this Guard listens on the public daemon port (40055) instead. For every job it:
 * <ol>
 *   <li>checks the HMAC token (--auth=...) made with the cluster key: right key, at most 2 minutes old, never used
 *       before (no replay);</li>
 *   <li>checks the job itself: main class ltde.Main, device niodev, no uploaded code, only known JVM options;</li>
 *   <li>forces the paths to LTDE's own folder (LTDE.jar, mpj, working folder ".") - so even a valid job can only
 *       start LTDE from this computer's LTDE folder, and it works on Windows and Linux alike;</li>
 *   <li>then passes the job to the real daemon and relays everything between the two.</li>
 * </ol>
 * Refused jobs are written to guard.log. Run as: java -cp LTDE.jar ltde.Guard PUBLIC_PORT INTERNAL_PORT
 */
public final class Guard {
    private Guard() {}

    static final long MAX_AGE_SECONDS = 120;
    private static final Map<String, Long> usedNonces = new ConcurrentHashMap<>();
    private static final Pattern JVM_OK = Pattern.compile(
            "-Xm[sx]\\d+[mMgG]|-Xss\\d+[kKmM]|-XX:\\+UseSerialGC|-XX:TieredStopAtLevel=1|-XX:CICompilerCount=\\d|"
                    + "-XX:(Min|Max)HeapFreeRatio=\\d+|-Dltde\\.[A-Za-z]+=[A-Za-z0-9._:-]*|-Dfile\\.encoding=UTF-8");

    /** Jobs currently being relayed (the daemon is never stopped while one runs). */
    private static final java.util.concurrent.atomic.AtomicInteger activeJobs = new java.util.concurrent.atomic.AtomicInteger();

    public static void main(String[] args) throws Exception {
        int publicPort = Integer.parseInt(args[0]), internalPort = Integer.parseInt(args[1]);
        Path keyFile = Path.of(args.length > 2 ? args[2] : "cluster.key");
        if (args.length > 4) watchOwner(Long.parseLong(args[3]), Path.of(args[4]));
        try (ServerSocket server = new ServerSocket(publicPort)) {
            log("Guard listening on port " + publicPort + ", daemon on 127.0.0.1:" + internalPort);
            while (true) {
                Socket s = server.accept();
                Thread t = new Thread(() -> handle(s, internalPort, keyFile), "guard " + s.getInetAddress());
                t.setDaemon(true);
                t.start();
            }
        }
    }

    private static void handle(Socket client, int internalPort, Path keyFile) {
        String from = client.getInetAddress().getHostAddress();
        try {
            // MPJ's starter connects to every agent first and sends the jobs afterwards, one by one - with many
            // computers (or a slow network) that can take a while, so allow up to 2 minutes
            client.setSoTimeout(120_000);
            DataInputStream in = new DataInputStream(client.getInputStream());
            int len = in.readInt();
            if (len <= 0 || len > 1_000_000) throw new SecurityException("bad request size");
            byte[] xml = new byte[len];
            in.readFully(xml);
            client.setSoTimeout(0);
            String fixed = check(new String(xml, StandardCharsets.UTF_8), Seal.load(keyFile));
            byte[] out = fixed.getBytes(StandardCharsets.UTF_8);
            Socket daemon = new Socket(InetAddress.getLoopbackAddress(), internalPort);
            DataOutputStream d = new DataOutputStream(daemon.getOutputStream());
            d.writeInt(out.length);
            d.write(out);
            d.flush();
            log("Accepted a job from " + from);
            activeJobs.incrementAndGet();
            try {
                Thread back = pipe(daemon.getInputStream(), client.getOutputStream(), client, daemon);
                pipe(client.getInputStream(), daemon.getOutputStream(), client, daemon);
                back.join();
            } finally {
                activeJobs.decrementAndGet();
            }
        } catch (java.io.EOFException probe) {               // "is an agent running here?" checks connect and close
            try {
                client.close();
            } catch (Exception ignored) { }
        } catch (Exception e) {
            log("REFUSED a job from " + from + ": " + e.getMessage());
            try {
                client.close();
            } catch (Exception ignored) { }
        }
    }

    /**
     * Checks a job ticket and returns it with safe paths; throws SecurityException with the reason if it is refused.
     * Package-private so it can be tested.
     */
    static String check(String xml, Seal seal) throws Exception {
        if (!seal.on()) throw new SecurityException("no cluster key on this computer - enter it in the launcher and start the agent again");
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        f.setExpandEntityReferences(false);
        Document doc = f.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        Element root = doc.getDocumentElement();
        List<String> appArgs = arguments(root, "AppArgs"), jvmArgs = arguments(root, "JvmArgs");
        String token = null;
        List<String> signed = new ArrayList<>();
        for (String a : appArgs) {
            if (a.startsWith("--auth=")) token = a.substring(7);
            else signed.add(a);
        }
        if (token == null) throw new SecurityException("no token (job not sent by an LTDE SOC with a cluster key)");
        String[] t = token.split("\\.");
        if (t.length != 3) throw new SecurityException("malformed token");
        long time = Long.parseLong(t[0]), now = System.currentTimeMillis() / 1000;
        if (Math.abs(now - time) > MAX_AGE_SECONDS) throw new SecurityException("token too old (are the computers' clocks right?)");
        if (!seal.tokenValid(time, t[1], t[2], jobText(signed, jvmArgs))) throw new SecurityException("wrong cluster key or changed job");
        // one job is sent to the daemon once per computer: a nonce may be used again only for the same job, within 2 min
        usedNonces.entrySet().removeIf(e -> now - e.getValue() > 2 * MAX_AGE_SECONDS);
        if (usedNonces.putIfAbsent(t[1] + "|" + text(root, "StartingRank"), now) != null) throw new SecurityException("replayed job");
        if (!"ltde.Main".equals(text(root, "MainClass"))) throw new SecurityException("only ltde.Main may be started");
        if (!"niodev".equals(text(root, "DeviceName"))) throw new SecurityException("only the niodev device is allowed");
        if ("true".equalsIgnoreCase(text(root, "ZippedSource"))) throw new SecurityException("uploaded code is not allowed");
        for (int i = 0; i < jvmArgs.size(); i++) {
            String a = jvmArgs.get(i);
            if (a.equals("-cp") && i + 1 < jvmArgs.size() && jvmArgs.get(i + 1).equals("LTDE.jar")) { i++; continue; }
            if (!JVM_OK.matcher(a).matches()) throw new SecurityException("JVM option not allowed: " + a);
        }
        // the paths always point into this computer's LTDE folder
        set(root, "ClassPath", "LTDE.jar");
        set(root, "WorkingDirectory", ".");
        set(root, "MPJ_HOME", "mpj");
        set(root, "sourceCode", "");
        set(root, "Debug", "false");
        set(root, "Profiler", "false");
        String user = text(root, "UserID");
        set(root, "UserID", user != null && user.matches("[A-Za-z0-9._-]{1,40}") ? user : "ltde");
        javax.xml.transform.Transformer tr = javax.xml.transform.TransformerFactory.newInstance().newTransformer();
        tr.setOutputProperty(javax.xml.transform.OutputKeys.OMIT_XML_DECLARATION, "yes");
        java.io.StringWriter w = new java.io.StringWriter();
        tr.transform(new javax.xml.transform.dom.DOMSource(doc), new javax.xml.transform.stream.StreamResult(w));
        return w.toString();
    }

    /** What the SOC signs: the program arguments (without the token) and the JVM options. */
    static String jobText(List<String> appArgs, List<String> jvmArgs) {
        return String.join("\u001f", appArgs) + "\u001e" + String.join("\u001f", jvmArgs);
    }

    private static List<String> arguments(Element root, String tag) {
        List<String> out = new ArrayList<>();
        NodeList l = root.getElementsByTagName(tag);
        if (l.getLength() == 0) return out;
        NodeList kids = l.item(0).getChildNodes();
        for (int i = 0; i < kids.getLength(); i++) {
            Node n = kids.item(i);
            if (n.getNodeType() == Node.ELEMENT_NODE && n.getNodeName().equals("Argument")) out.add(n.getTextContent().trim());
        }
        return out;
    }

    private static String text(Element root, String tag) {
        NodeList l = root.getElementsByTagName(tag);
        return l.getLength() == 0 ? null : l.item(0).getTextContent().trim();
    }

    private static void set(Element root, String tag, String value) {
        NodeList l = root.getElementsByTagName(tag);
        if (l.getLength() > 0) l.item(0).setTextContent(value);
    }

    /** Copies one direction of the connection; closes both sockets when it ends. */
    /**
     * Self-closing: the owner file holds the process id of the launcher that started (or last reused) the agent; "0"
     * means "keep running until stopped" (headless agent on Linux). Every 5 s: if the owner process is gone and no job
     * is running, the MPJ daemon, everything it started and this Guard are stopped - so closing, crashing or killing
     * the launcher never leaves the daemon running in the background.
     */
    private static void watchOwner(long daemonPid, Path ownerFile) {
        Thread w = new Thread(() -> {
            while (true) {
                try {
                    Thread.sleep(5000);
                    long owner = Files.exists(ownerFile) ? Long.parseLong(Files.readString(ownerFile).trim()) : 0;
                    boolean ownerAlive = owner == 0 || ProcessHandle.of(owner).map(ProcessHandle::isAlive).orElse(false);
                    boolean daemonAlive = ProcessHandle.of(daemonPid).map(ProcessHandle::isAlive).orElse(false);
                    if (!daemonAlive || (!ownerAlive && activeJobs.get() == 0)) {
                        log(daemonAlive ? "The launcher (process " + owner + ") is closed - stopping the MPJ daemon and the Guard."
                                : "The MPJ daemon has ended - stopping the Guard.");
                        ProcessHandle.of(daemonPid).ifPresent(h -> {
                            h.descendants().forEach(ProcessHandle::destroyForcibly);
                            h.destroyForcibly();
                        });
                        Files.deleteIfExists(ownerFile);
                        Runtime.getRuntime().halt(0);
                    }
                } catch (Exception ignored) { }
            }
        }, "owner watch");
        w.setDaemon(true);
        w.start();
    }

    private static Thread pipe(InputStream in, OutputStream out, Socket a, Socket b) {
        Thread t = new Thread(() -> {
            byte[] buf = new byte[16384];
            try {
                for (int n; (n = in.read(buf)) > 0; ) {
                    out.write(buf, 0, n);
                    out.flush();
                }
            } catch (Exception ignored) {
            } finally {
                try { a.close(); } catch (Exception ignored) { }
                try { b.close(); } catch (Exception ignored) { }
            }
        }, "guard pipe");
        t.setDaemon(true);
        t.start();
        return t;
    }

    private static synchronized void log(String s) {
        try {
            Files.writeString(Path.of("guard.log"), LocalDateTime.now() + "  " + s + System.lineSeparator(),
                    StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (Exception ignored) { }
    }
}
