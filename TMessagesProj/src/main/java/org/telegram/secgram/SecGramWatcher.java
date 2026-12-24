/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.content.Context;
import android.content.SharedPreferences;
import android.widget.Toast;

import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.ApplicationLoader;
import org.telegram.messenger.FileLog;
import org.telegram.messenger.MessageObject;
import org.telegram.messenger.MessagesController;
import org.telegram.messenger.NotificationCenter;
import org.telegram.messenger.UserConfig;
import org.telegram.tgnet.TLRPC;

import java.util.ArrayList;
import java.util.List;

// Watches incoming messages: scam warnings for strangers and the watchlist.
public final class SecGramWatcher implements NotificationCenter.NotificationCenterDelegate {

    private static boolean started;
    private static volatile List<WatchTerms.Term> terms;

    private final int account;

    private SecGramWatcher(int account) {
        this.account = account;
    }

    public static void start() {
        if (started) {
            return;
        }
        started = true;
        for (int a = 0; a < UserConfig.MAX_ACCOUNT_COUNT; ++a) {
            NotificationCenter.getInstance(a).addObserver(new SecGramWatcher(a), NotificationCenter.didReceiveNewMessages);
        }
        SecGramTools.startClipboardGuard();
        ThreatData.preload();
        AndroidUtilities.runOnUIThread(() -> SessionGuard.checkAll(true), 8000);
        SecGramUtils.work().postRunnable(() -> {
            final Context context = ApplicationLoader.applicationContext;
            MetadataStripper.deleteOldCopies(context.getCacheDir());
            SecGramUpdater.deleteInstalled(context);
            SecGramUtils.deleteShared();
        });
    }

    private static SharedPreferences prefs() {
        return ApplicationLoader.applicationContext.getSharedPreferences("secgram", Context.MODE_PRIVATE);
    }

    public static String watchlistText() {
        return prefs().getString("watchlist", "");
    }

    public static void setWatchlistText(String text) {
        prefs().edit().putString("watchlist", text).apply();
        terms = null;
    }

    static void resetTerms() {
        terms = null;
    }

    private static List<WatchTerms.Term> terms() {
        List<WatchTerms.Term> result = terms;
        if (result == null) {
            terms = result = WatchTerms.parse(watchlistText());
        }
        return result;
    }

    @Override
    @SuppressWarnings("unchecked")
    public void didReceivedNotification(int id, int account, Object... args) {
        if (id != NotificationCenter.didReceiveNewMessages || args.length < 3 || (boolean) args[2]) {
            return;
        }
        final long dialogId = (long) args[0];
        final ArrayList<MessageObject> messages = (ArrayList<MessageObject>) args[1];
        final MessagesController controller = MessagesController.getInstance(this.account);
        for (MessageObject object : messages) {
            if (object == null || object.isOut() || object.messageOwner == null) {
                continue;
            }
            checkAddedToGroup(controller, dialogId, object);
            final String text = object.messageOwner.message == null ? "" : object.messageOwner.message;
            if (text.isEmpty()) {
                continue;
            }
            final String chat = dialogId > 0
                ? userName(controller.getUser(dialogId))
                : (controller.getChat(-dialogId) != null ? controller.getChat(-dialogId).title : String.valueOf(dialogId));
            final TLRPC.User user = dialogId > 0 ? controller.getUser(dialogId) : null;
            final boolean stranger = user != null && !user.contact && !user.bot && !user.self && !user.verified;
            final int messageId = object.getId();
            final int date = object.messageOwner.date;
            // Slow for long texts and user expressions: not on the UI thread.
            SecGramUtils.watch().postRunnable(() -> {
                try {
                    check(dialogId, chat, stranger, messageId, date, text);
                } catch (Throwable e) {
                    FileLog.e(e);
                }
            });
        }
    }

    private void check(long dialogId, String chat, boolean stranger, int messageId, int date, String text) {
        if (stranger && SecGramConfig.get(SecGramConfig.SCAM_DETECTOR)) {
            final Finding.Report report = ScamDetector.analyze(text, true);
            if (report.atLeast(Finding.Severity.WARNING)) {
                toast("⚠️ Возможное мошенничество от " + chat + "\n" + report.findings.get(0).text);
            }
        }
        SecGramTools.collectIocs(dialogId, chat, messageId, date, text);
        if (SecGramConfig.get(SecGramConfig.WATCHLIST)) {
            final WatchTerms.Hit hit = WatchTerms.match(terms(), text);
            if (hit != null) {
                Monitoring.add(hit.term.label, hit.found, hit.term.important, dialogId, chat, messageId, date, text);
                if (!PanicPin.hidden()) {
                    Alerts.show("watch" + dialogId, "🔔 " + hit.found, chat + ": " + (text.length() > 300 ? text.substring(0, 300) : text), hit.term.important, account, dialogId);
                }
            }
        }
    }

    // Somebody not in contacts added you to a group: a common start of
    // spam, phishing and "investment" scams.
    private void checkAddedToGroup(MessagesController controller, long dialogId, MessageObject object) {
        final TLRPC.MessageAction action = object.messageOwner.action;
        if (!SecGramConfig.get(SecGramConfig.SCAM_DETECTOR) || !(action instanceof TLRPC.TL_messageActionChatAddUser)) {
            return;
        }
        final long self = UserConfig.getInstance(account).getClientUserId();
        if (action.users == null || !action.users.contains(self)) {
            return;
        }
        final long by = object.getFromChatId();
        final TLRPC.User user = by > 0 ? controller.getUser(by) : null;
        if (user == null || user.contact || user.self) {
            return;
        }
        final TLRPC.Chat chat = controller.getChat(-dialogId);
        toast("⚠️ Вас добавил в группу незнакомец\n«" + userName(user) + "» добавил вас в «" + (chat == null ? "?" : chat.title) + "». Так рассылают спам и фишинг — можно выйти и пожаловаться.");
    }

    private static String userName(TLRPC.User user) {
        if (user == null) {
            return "?";
        }
        final String name = ((user.first_name == null ? "" : user.first_name) + " " + (user.last_name == null ? "" : user.last_name)).trim();
        return name.isEmpty() ? String.valueOf(user.id) : name;
    }

    private static void toast(String text) {
        AndroidUtilities.runOnUIThread(() -> Toast.makeText(ApplicationLoader.applicationContext, text, Toast.LENGTH_LONG).show());
    }
}
