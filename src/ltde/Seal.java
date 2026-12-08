package ltde;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Locale;

/**
 * Security between the SOC server and the agents, based on ONE shared secret: the <b>cluster key</b>, a passphrase
 * typed into the launcher on every computer (stored in cluster.key in the LTDE folder).
 * <ul>
 *   <li><b>Job requests are authenticated</b>: the SOC adds an HMAC-SHA256 token to every job it sends to an agent's
 *       MPJ daemon; the agent's {@link Guard} refuses jobs without a valid, fresh, never-seen-before token. So nobody
 *       else on the network can make an agent run programs or join their own "SOC" to steal its logs.</li>
 *   <li><b>Every MPI message is encrypted and authenticated</b> with AES-256-GCM: orders, logs and alerts cannot be
 *       read or changed on the network (MPJ Express itself sends everything as plain text).</li>
 * </ul>
 * Both keys are derived from the passphrase with PBKDF2 (200,000 rounds), so the passphrase itself never travels.
 */
final class Seal {
    /** No key: messages are sent as they are (only used for "This computer only", where nothing leaves the PC). */
    static final Seal OFF = new Seal(null, null, "");

    private static final SecureRandom RANDOM = new SecureRandom();
    private final SecretKeySpec aes;
    private final byte[] ticketKey;
    /** A short fingerprint of the key (safe to show), so users can check that all computers use the same key. */
    final String fingerprint;

    private Seal(SecretKeySpec aes, byte[] ticketKey, String fingerprint) {
        this.aes = aes;
        this.ticketKey = ticketKey;
        this.fingerprint = fingerprint;
    }

    /** True if a cluster key is set (messages are encrypted). */
    boolean on() {
        return aes != null;
    }

    /** Derives the keys from the passphrase. A blank passphrase gives {@link #OFF}. */
    static Seal of(String passphrase) {
        if (passphrase == null || passphrase.isBlank()) return OFF;
        try {
            byte[] master = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(new PBEKeySpec(
                    passphrase.trim().toCharArray(), "LTDE cluster key v1".getBytes(StandardCharsets.UTF_8), 200_000, 256)).getEncoded();
            byte[] data = hmac(master, "data"), ticket = hmac(master, "ticket"), fp = hmac(master, "fingerprint");
            return new Seal(new SecretKeySpec(data, "AES"), ticket, HexFormat.of().formatHex(fp, 0, 4).toUpperCase(Locale.ROOT));
        } catch (Exception e) {
            throw new IllegalStateException("cannot derive the cluster key: " + e, e);
        }
    }

    /** Reads the key file (OFF if there is none). */
    static Seal load(Path file) {
        try {
            return Files.exists(file) ? of(Files.readString(file)) : OFF;
        } catch (IOException e) {
            return OFF;
        }
    }

    /** A new random passphrase that is easy to type: five groups of four letters/digits (about 100 bits). */
    static String newPassphrase() {
        String chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 20; i++) {
            if (i > 0 && i % 4 == 0) sb.append('-');
            sb.append(chars.charAt(RANDOM.nextInt(chars.length())));
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------ messages

    /** Serialises and encrypts an object for sending (returns the object itself when the key is off). */
    Object wrap(Object o) throws IOException {
        if (aes == null) return o;
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(o);
        }
        try {
            byte[] iv = new byte[12];
            RANDOM.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, aes, new GCMParameterSpec(128, iv));
            byte[] ct = c.doFinal(bytes.toByteArray());
            byte[] msg = new byte[12 + ct.length];
            System.arraycopy(iv, 0, msg, 0, 12);
            System.arraycopy(ct, 0, msg, 12, ct.length);
            return msg;
        } catch (Exception e) {
            throw new IOException("encryption failed: " + e, e);
        }
    }

    /** Decrypts and checks a received message. Throws if it was changed or sent with another key. */
    Object unwrap(Object o) throws IOException {
        if (aes == null) return o;
        if (!(o instanceof byte[] msg) || msg.length < 28) throw new IOException("unencrypted or damaged message (is the cluster key the same on every computer?)");
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, aes, new GCMParameterSpec(128, msg, 0, 12));
            byte[] plain = c.doFinal(msg, 12, msg.length - 12);
            try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(plain))) {
                return in.readObject();
            }
        } catch (javax.crypto.AEADBadTagException bad) {
            throw new IOException("message rejected: wrong cluster key or changed on the network");
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("cannot read message: " + e, e);
        }
    }

    // ------------------------------------------------------------------ job tokens (checked by Guard)

    /** The token for a job: "time.nonce.hmac", where the HMAC covers the time, the nonce and the job's arguments. */
    String token(String jobText) {
        long now = System.currentTimeMillis() / 1000;
        byte[] n = new byte[12];
        RANDOM.nextBytes(n);
        String nonce = HexFormat.of().formatHex(n);
        return now + "." + nonce + "." + HexFormat.of().formatHex(hmac(ticketKey, now + "|" + nonce + "|" + jobText));
    }

    /** True if the token is the right HMAC for these values (constant-time comparison). */
    boolean tokenValid(long time, String nonce, String mac, String jobText) {
        if (ticketKey == null) return false;
        byte[] expected = hmac(ticketKey, time + "|" + nonce + "|" + jobText);
        try {
            return MessageDigest.isEqual(expected, HexFormat.of().parseHex(mac));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static byte[] hmac(byte[] key, String text) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return m.doFinal(text.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
