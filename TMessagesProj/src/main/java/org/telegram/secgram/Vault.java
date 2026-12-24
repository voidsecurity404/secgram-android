/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import org.telegram.messenger.ApplicationLoader;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

// Encrypted files: AES-256-GCM with a random data key, which is itself
// encrypted by a key that never leaves the Android Keystore.
//
// File: "SGV1", 8 random bytes, then chunks: length, last flag, ciphertext.
// The chunk number and the last flag are authenticated, so chunks can't be
// reordered, removed or cut off unnoticed.
final class Vault {

    private static final byte[] MAGIC = { 'S', 'G', 'V', '1' };
    private static final int CHUNK = 1 << 18;
    private static final String ALIAS = "secgram_vault";

    private static SecretKey cachedKey;

    private Vault() {
    }

    // Not included in Android backups: another phone can't decrypt it.
    static File folder() {
        final File folder = new File(ApplicationLoader.applicationContext.getNoBackupFilesDir(), "secgram_vault");
        folder.mkdirs();
        return folder;
    }

    static synchronized SecretKey key() throws GeneralSecurityException, IOException {
        if (cachedKey != null) {
            return cachedKey;
        }
        final File file = new File(folder(), "key");
        final KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (file.exists()) {
            // Never make a new key here: that would lose everything saved.
            final SecretKey master = (SecretKey) store.getKey(ALIAS, null);
            if (master == null) {
                throw new GeneralSecurityException("ключ хранилища потерян");
            }
            final byte[] data = SecGramUtils.readFully(file);
            if (data.length < 13) {
                throw new GeneralSecurityException("файл ключа повреждён");
            }
            final Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, master, new GCMParameterSpec(128, data, 0, 12));
            return cachedKey = new SecretKeySpec(cipher.doFinal(data, 12, data.length - 12), "AES");
        }
        final KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build());
        final SecretKey master = generator.generateKey();
        final byte[] raw = new byte[32];
        new SecureRandom().nextBytes(raw);
        final Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, master);
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(cipher.getIV());
        out.write(cipher.doFinal(raw));
        SecGramUtils.writeAtomically(file, out.toByteArray());
        return cachedKey = new SecretKeySpec(raw, "AES");
    }

    private static Cipher cipher(int mode, SecretKey key, byte[] prefix, int number, boolean last) throws GeneralSecurityException {
        final Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        final byte[] iv = ByteBuffer.allocate(12).put(prefix).putInt(number).array();
        cipher.init(mode, key, new GCMParameterSpec(128, iv));
        cipher.updateAAD(new byte[] { (byte) (last ? 1 : 0) });
        return cipher;
    }

    private static int fill(InputStream in, byte[] buffer) throws IOException {
        int read = 0;
        while (read < buffer.length) {
            final int n = in.read(buffer, read, buffer.length - read);
            if (n < 0) {
                break;
            }
            read += n;
        }
        return read;
    }

    static void encrypt(InputStream in, OutputStream target, SecretKey key) throws GeneralSecurityException, IOException {
        final DataOutputStream out = new DataOutputStream(target);
        final byte[] prefix = new byte[8];
        new SecureRandom().nextBytes(prefix);
        out.write(MAGIC);
        out.write(prefix);
        byte[] current = new byte[CHUNK];
        byte[] next = new byte[CHUNK];
        int size = fill(in, current);
        for (int number = 0; ; ++number) {
            final int nextSize = size < CHUNK ? 0 : fill(in, next);
            final boolean last = nextSize == 0;
            final byte[] data = cipher(Cipher.ENCRYPT_MODE, key, prefix, number, last).doFinal(current, 0, size);
            out.writeInt(data.length);
            out.writeBoolean(last);
            out.write(data);
            if (last) {
                break;
            }
            final byte[] swap = current;
            current = next;
            next = swap;
            size = nextSize;
        }
        out.flush();
    }

    static void decrypt(InputStream source, OutputStream out, SecretKey key) throws GeneralSecurityException, IOException {
        final DataInputStream in = new DataInputStream(source);
        final byte[] magic = new byte[4];
        final byte[] prefix = new byte[8];
        in.readFully(magic);
        if (!Arrays.equals(magic, MAGIC)) {
            throw new IOException("не файл хранилища SecGram");
        }
        in.readFully(prefix);
        for (int number = 0; ; ++number) {
            final int size;
            try {
                size = in.readInt();
            } catch (EOFException e) {
                throw new IOException("файл хранилища обрезан");
            }
            if (size < 16 || size > CHUNK + 16) {
                throw new IOException("файл хранилища повреждён");
            }
            final boolean last = in.readBoolean();
            final byte[] data = new byte[size];
            in.readFully(data);
            out.write(cipher(Cipher.DECRYPT_MODE, key, prefix, number, last).doFinal(data));
            if (last) {
                if (in.read() >= 0) {
                    throw new IOException("файл хранилища повреждён");
                }
                return;
            }
        }
    }

    // The old file stays until the new one is completely written.
    static void write(File file, InputStream content, SecretKey key) throws GeneralSecurityException, IOException {
        final File temp = new File(file.getPath() + ".tmp");
        boolean done = false;
        try {
            try (FileOutputStream raw = new FileOutputStream(temp); BufferedOutputStream out = new BufferedOutputStream(raw)) {
                encrypt(content, out, key);
                out.flush();
                raw.getFD().sync();
            }
            done = temp.renameTo(file);
            if (!done) {
                throw new IOException("rename failed: " + file.getName());
            }
        } finally {
            if (!done) {
                temp.delete();
            }
        }
    }

    static void write(File file, byte[] content) throws GeneralSecurityException, IOException {
        write(file, new ByteArrayInputStream(content), key());
    }

    static byte[] read(File file) throws GeneralSecurityException, IOException {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        copyTo(file, out);
        return out.toByteArray();
    }

    static void copyTo(File file, OutputStream out) throws GeneralSecurityException, IOException {
        try (InputStream in = new BufferedInputStream(new FileInputStream(file))) {
            decrypt(in, out, key());
        }
    }

    // Everything encrypted becomes unreadable at once, even if the deleted
    // files could be recovered from the flash memory.
    static synchronized void destroy() {
        cachedKey = null;
        try {
            final KeyStore store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            store.deleteEntry(ALIAS);
        } catch (Exception ignore) {
        }
        deleteRecursively(folder());
    }

    static void deleteRecursively(File file) {
        final File[] files = file.listFiles();
        if (files != null) {
            for (File child : files) {
                deleteRecursively(child);
            }
        }
        file.delete();
    }
}
