/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;

import androidx.core.app.NotificationCompat;
import androidx.core.app.NotificationManagerCompat;

import org.telegram.messenger.ApplicationLoader;
import org.telegram.messenger.FileLog;
import org.telegram.messenger.R;
import org.telegram.ui.LaunchActivity;

// Notifications of SecGram itself: seen when the app is not open, too.
final class Alerts {

    private static final String IMPORTANT = "secgram_important";
    private static final String QUIET = "secgram_quiet";

    private Alerts() {
    }

    private static void createChannels(Context context) {
        if (Build.VERSION.SDK_INT < 26) {
            return;
        }
        final NotificationManager manager = context.getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(IMPORTANT, "SecGram: важное", NotificationManager.IMPORTANCE_HIGH));
        manager.createNotificationChannel(new NotificationChannel(QUIET, "SecGram: наблюдение", NotificationManager.IMPORTANCE_LOW));
    }

    // Repeated alerts with the same tag replace each other.
    // dialogId 0: just opens the app.
    static void show(String tag, String title, String text, boolean important, int account, long dialogId) {
        final Context context = ApplicationLoader.applicationContext;
        try {
            createChannels(context);
            final Intent intent = new Intent(context, LaunchActivity.class);
            intent.setFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP);
            intent.putExtra("currentAccount", account);
            if (dialogId != 0) {
                intent.setAction("com.tmessages.openchat" + Math.random() + Integer.MAX_VALUE);
                if (dialogId > 0) {
                    intent.putExtra("userId", dialogId);
                } else {
                    intent.putExtra("chatId", -dialogId);
                }
            }
            final PendingIntent open = PendingIntent.getActivity(context, tag.hashCode(), intent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            final NotificationCompat.Builder builder = new NotificationCompat.Builder(context, important ? IMPORTANT : QUIET)
                .setSmallIcon(R.drawable.notification)
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(new NotificationCompat.BigTextStyle().bigText(text))
                .setAutoCancel(true)
                .setContentIntent(open)
                // Nothing about the investigation on the lock screen.
                .setVisibility(NotificationCompat.VISIBILITY_SECRET)
                .setPriority(important ? NotificationCompat.PRIORITY_HIGH : NotificationCompat.PRIORITY_LOW);
            if (important) {
                builder.setDefaults(NotificationCompat.DEFAULT_ALL);
            }
            NotificationManagerCompat.from(context).notify("secgram_" + tag, 1, builder.build());
        } catch (Exception e) {
            FileLog.e(e); // For example without the permission.
        }
    }
}
