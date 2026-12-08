package ltde;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Risk of an alert (0-100), with the reasons, so the analyst knows what to look at first. Severity says how bad this
 * KIND of threat is; risk also weighs THIS case: did the attack succeed, is an administrator account involved, does it
 * come from the internet, does it keep happening, did it reach several computers, is it recent.
 */
final class Risk {
    final int score;
    final String level;          // Low / Medium / High / Critical
    final List<String> reasons;

    private Risk(int score, List<String> reasons) {
        this.score = Math.max(1, Math.min(100, score));
        this.level = this.score >= 85 ? "Critical" : this.score >= 65 ? "High" : this.score >= 40 ? "Medium" : "Low";
        this.reasons = reasons;
    }

    /**
     * @param a       the alert
     * @param repeats how many alerts of the same kind the same device has (including this one)
     */
    static Risk of(Alert a, int repeats) {
        List<String> why = new ArrayList<>();
        int s = switch (a.severity) {
            case LOW -> 20;
            case MEDIUM -> 42;
            case HIGH -> 64;
            case CRITICAL -> 80;
        };
        why.add("Severity " + a.severity.name().toLowerCase(Locale.ROOT) + ": base score " + s);
        String text = (a.title + " " + a.details).toLowerCase(Locale.ROOT);
        if (a.threat == Threat.ACCOUNT_COMPROMISE || text.contains("succeeded") || text.contains("accepted password")) {
            s += 10;
            why.add("+10 the attack appears to have SUCCEEDED (an attacker may already be inside)");
        }
        if (a.threat != null && a.threat.isCorrelation()) {
            s += 6;
            why.add("+6 confirmed by several related events (correlation), so unlikely to be a false alarm");
        }
        String who = a.who.toLowerCase(Locale.ROOT);
        if (who.matches(".*\\b(admin|administrator|root|domain admins|sa)\\b.*") || text.contains("administrators")) {
            s += 8;
            why.add("+8 an administrator / root account is involved");
        }
        if (isPublicIp(a.who)) {
            s += 5;
            why.add("+5 the source " + a.who + " is an internet address (outside your network)");
        }
        if (a.device.contains(", ")) {
            int n = a.device.split(", ").length;
            s += Math.min(10, 3 * n);
            why.add("+" + Math.min(10, 3 * n) + " it involves " + n + " computers");
        }
        if (repeats >= 3) {
            int add = repeats >= 20 ? 8 : repeats >= 10 ? 5 : 3;
            s += add;
            why.add("+" + add + " it happened " + repeats + " times on this device (persistent activity)");
        }
        long ageH = (System.currentTimeMillis() - a.time) / 3_600_000L;
        if (ageH > 24 * 7) {
            s -= 10;
            why.add("-10 it is more than a week old");
        } else if (ageH < 1) {
            s += 4;
            why.add("+4 it happened in the last hour (may still be going on)");
        }
        if (!a.status.open()) {
            s -= 40;
            why.add("-40 marked as handled");
        }
        return new Risk(s, why);
    }

    /** True for an IPv4 address that is not private, loopback or link-local. */
    static boolean isPublicIp(String s) {
        if (s == null || !s.matches("\\d{1,3}(\\.\\d{1,3}){3}")) return false;
        String[] p = s.split("\\.");
        int a = Integer.parseInt(p[0]), b = Integer.parseInt(p[1]);
        return !(a == 10 || a == 127 || a == 0 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 169 && b == 254) || a >= 224);
    }

    /** Colour for the level (same palette as severities). */
    java.awt.Color color() {
        return switch (level) {
            case "Critical" -> AlertsPanel.color(Threat.Severity.CRITICAL);
            case "High" -> AlertsPanel.color(Threat.Severity.HIGH);
            case "Medium" -> AlertsPanel.color(Threat.Severity.MEDIUM);
            default -> AlertsPanel.color(Threat.Severity.LOW);
        };
    }
}
