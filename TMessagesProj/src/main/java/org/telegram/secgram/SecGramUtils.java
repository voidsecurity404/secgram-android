/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.app.Activity;
import android.content.Context;
import android.widget.TextView;
import android.widget.Toast;

import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.ApplicationLoader;
import org.telegram.messenger.DispatchQueue;
import org.telegram.ui.ActionBar.Theme;
import org.telegram.ui.LaunchActivity;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;

// Threads, files and small UI helpers shared by the SecGram code.
final class SecGramUtils {

    // Telegram's own globalQueue must not wait for our downloads and scans.
    private static final class Work {
        static final DispatchQueue QUEUE = new DispatchQueue("secgramWork");
    }

    private static final class Net {
        static final DispatchQueue QUEUE = new DispatchQueue("secgramNet");
    }

    // Apart from Work: a slow user regex must not delay anything else.
    private static final class Watch {
        static final DispatchQueue QUEUE = new DispatchQueue("secgramWatch");
    }

    private SecGramUtils() {
    }

    static DispatchQueue work() {
        return Work.QUEUE;
    }

    static DispatchQueue net() {
        return Net.QUEUE;
    }

    static DispatchQueue watch() {
        return Watch.QUEUE;
    }

    // The new content replaces the file only when it is completely written.
    static void writeAtomically(File file, String text) throws IOException {
        final File temp = new File(file.getPath() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(temp)) {
            out.write(text.getBytes("UTF-8"));
            out.getFD().sync();
        }
        if (!temp.renameTo(file)) {
            temp.delete();
            throw new IOException("rename failed: " + file.getName());
        }
    }

    static byte[] readFully(File file) throws IOException {
        final byte[] data = new byte[(int) file.length()];
        int read = 0;
        try (InputStream in = new FileInputStream(file)) {
            while (read < data.length) {
                final int n = in.read(data, read, data.length - read);
                if (n <= 0) {
                    break;
                }
                read += n;
            }
        }
        return read == data.length ? data : java.util.Arrays.copyOf(data, read);
    }

    // An activity able to show a dialog now, or null.
    static Activity aliveActivity(Context context) {
        Activity activity = AndroidUtilities.findActivity(context);
        if (activity == null) {
            activity = LaunchActivity.instance;
        }
        return activity != null && AndroidUtilities.isSafeToShow(activity) ? activity : null;
    }

    static void toast(String text) {
        AndroidUtilities.runOnUIThread(() -> Toast.makeText(ApplicationLoader.applicationContext, text, Toast.LENGTH_LONG).show());
    }

    // Plain Android views don't follow the Telegram theme: without this
    // the text is black on black in dark themes.
    static <T extends TextView> T themed(T view) {
        view.setTextColor(Theme.getColor(Theme.key_dialogTextBlack));
        view.setHintTextColor(Theme.getColor(Theme.key_dialogTextHint));
        return view;
    }
}
