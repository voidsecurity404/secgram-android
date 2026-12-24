/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.view.Gravity;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.TextView;
import android.widget.Toast;

import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.ApplicationLoader;
import org.telegram.messenger.DispatchQueue;
import org.telegram.messenger.FileLog;
import org.telegram.ui.ActionBar.Theme;
import org.telegram.ui.LaunchActivity;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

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
        writeAtomically(file, text.getBytes("UTF-8"));
    }

    static void writeAtomically(File file, byte[] content) throws IOException {
        final File temp = new File(file.getPath() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(temp)) {
            out.write(content);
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

    static SharedPreferences prefs() {
        return ApplicationLoader.applicationContext.getSharedPreferences("secgram", Context.MODE_PRIVATE);
    }

    // Files for the "share" dialog; removed at the next start.
    static File shareFolder() {
        final File folder = new File(ApplicationLoader.applicationContext.getCacheDir(), "secgram_share");
        folder.mkdirs();
        return folder;
    }

    static void deleteShared() {
        Vault.deleteRecursively(shareFolder());
    }

    interface Writer {
        void write(OutputStream out) throws Exception;
    }

    // Writes a file in the background and offers to share it.
    static void export(Activity activity, String name, String mime, Writer writer) {
        toast("Готовится файл…");
        work().postRunnable(() -> {
            final File file = new File(shareFolder(), name);
            try {
                try (OutputStream out = new BufferedOutputStream(new FileOutputStream(file))) {
                    writer.write(out);
                }
                AndroidUtilities.runOnUIThread(() -> {
                    if (AndroidUtilities.isSafeToShow(activity)) {
                        SecGramTools.share(activity, file, mime);
                    }
                });
            } catch (Throwable e) {
                FileLog.e(e);
                file.delete();
                toast("Ошибка: " + e.getMessage());
            }
        });
    }

    interface Text {
        void run(String text);
    }

    static void askText(Activity activity, String title, String hint, String value, boolean multiline, Text done) {
        askText(activity, title, hint, value, multiline, false, done);
    }

    static void askText(Activity activity, String title, String hint, String value, boolean multiline, boolean allowEmpty, Text done) {
        final EditText field = themed(new EditText(activity));
        field.setText(value);
        field.setHint(hint);
        if (multiline) {
            field.setMinLines(4);
            field.setGravity(Gravity.TOP);
        } else {
            field.setSingleLine(true);
        }
        final FrameLayout box = new FrameLayout(activity);
        box.setPadding(AndroidUtilities.dp(24), AndroidUtilities.dp(8), AndroidUtilities.dp(24), 0);
        box.addView(field);
        new WorkDialog(activity)
            .setTitle(title)
            .setView(box)
            .setPositiveButton("Готово", (d, w) -> {
                final String text = field.getText().toString().trim();
                if (allowEmpty || !text.isEmpty()) {
                    done.run(text);
                }
            })
            .setNegativeButton("Отмена", null)
            .show();
    }

    // Long text which can be scrolled, selected and copied.
    static void showText(Activity activity, String title, String text) {
        if (!AndroidUtilities.isSafeToShow(activity)) {
            return;
        }
        new WorkDialog(activity)
            .setTitle(title)
            .setMessage(text)
            .setPositiveButton("Закрыть", null)
            .setNegativeButton("Копировать", (d, w) -> AndroidUtilities.addToClipboard(text))
            .show();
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
