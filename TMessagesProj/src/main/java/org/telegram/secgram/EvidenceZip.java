/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import java.io.ByteArrayInputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashSet;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

// ZIP with a manifest of SHA-256 sums, checked by "sha256sum -c manifest.txt".
final class EvidenceZip implements Closeable {

    private final ZipOutputStream zip;
    private final StringBuilder manifest = new StringBuilder();
    private final Set<String> names = new HashSet<>();

    EvidenceZip(OutputStream out) {
        zip = new ZipOutputStream(out);
    }

    static String hex(byte[] data) {
        final StringBuilder result = new StringBuilder(data.length * 2);
        for (byte b : data) {
            result.append(Character.forDigit((b >> 4) & 15, 16)).append(Character.forDigit(b & 15, 16));
        }
        return result.toString();
    }

    static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // A name safe for every system; received files may be called "../../x".
    static String safeName(String name) {
        String result = name.replaceAll("[^\\p{L}\\p{N}._ -]", "_").replaceAll("\\.{2,}", "_").trim();
        if (result.length() > 100) {
            result = result.substring(result.length() - 100);
        }
        return result.isEmpty() || result.equals(".") ? "file" : result;
    }

    // Returns the name really used: repeated names get a number.
    String add(String name, InputStream in) throws IOException {
        String unique = name;
        for (int i = 2; !names.add(unique); ++i) {
            final int slash = name.lastIndexOf('/');
            unique = name.substring(0, slash + 1) + i + "_" + name.substring(slash + 1);
        }
        final MessageDigest digest = sha256();
        zip.putNextEntry(new ZipEntry(unique));
        final byte[] buffer = new byte[1 << 16];
        int n;
        while ((n = in.read(buffer)) > 0) {
            digest.update(buffer, 0, n);
            zip.write(buffer, 0, n);
        }
        zip.closeEntry();
        manifest.append(hex(digest.digest())).append("  ").append(unique).append('\n');
        return unique;
    }

    String add(String name, byte[] data) throws IOException {
        return add(name, new ByteArrayInputStream(data));
    }

    // Returns the SHA-256 of the manifest, which vouches for everything.
    String finish() throws IOException {
        final byte[] data = manifest.toString().getBytes("UTF-8");
        final String hash = hex(sha256().digest(data));
        zip.putNextEntry(new ZipEntry("manifest.txt"));
        zip.write(data);
        zip.closeEntry();
        zip.putNextEntry(new ZipEntry("manifest.sha256"));
        zip.write((hash + "  manifest.txt\n").getBytes("UTF-8"));
        zip.closeEntry();
        zip.finish();
        return hash;
    }

    @Override
    public void close() throws IOException {
        zip.close();
    }
}
