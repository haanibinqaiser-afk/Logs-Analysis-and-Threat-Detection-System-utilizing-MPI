package ltde;

import java.io.Serializable;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Collections;
import java.util.Locale;

/**
 * Description of the machine one MPI process is running on.
 * Each rank sends this to rank 0 once at start-up (MPI Gather), so the SOC knows its devices.
 */
public class DeviceInfo implements Serializable {
    private static final long serialVersionUID = 1L;

    public int rank;
    public String host, ip, os;
    public int cores;
    public boolean admin;
    /** Only the first rank on each computer reads that computer's logs (so logs are not collected twice). */
    public boolean collector;

    /** Describes the computer this MPI process runs on: name, network address, Windows version, CPU cores and admin rights. */
    public static DeviceInfo ofThisMachine(int rank) {
        DeviceInfo d = new DeviceInfo();
        d.rank = rank;
        d.os = System.getProperty("os.name");
        d.cores = Runtime.getRuntime().availableProcessors();
        d.ip = lanAddress();
        d.admin = isAdmin();
        try {
            d.host = InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            d.host = "device-" + rank;
        }
        return d;
    }

    /** True when running on Windows (LTDE is a Windows application). */
    public static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }

    /** The machine's real network address (skips loopback and virtual adapters such as VMware/VirtualBox). */
    static String lanAddress() {
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                String name = (ni.getDisplayName() + ni.getName()).toLowerCase(Locale.ROOT);
                if (!ni.isUp() || ni.isLoopback() || ni.isVirtual() || name.contains("vmware") || name.contains("virtual")
                        || name.contains("vbox") || name.contains("hyper-v") || name.contains("wsl")) continue;
                for (InetAddress a : Collections.list(ni.getInetAddresses())) {
                    if (a instanceof Inet4Address && a.isSiteLocalAddress()) return a.getHostAddress();
                }
            }
        } catch (Exception ignored) { }
        return "127.0.0.1";
    }

    /** True if LTDE runs with administrator rights ("net session" only works for administrators). Needed to read the Security log. */
    static boolean isAdmin() {
        try {
            Process p = new ProcessBuilder("net", "session").redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
            return p.waitFor() == 0;
        } catch (Exception e) {
            return false;
        }
    }
}
