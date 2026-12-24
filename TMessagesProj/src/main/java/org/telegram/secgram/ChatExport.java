/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import org.json.JSONObject;
import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.DialogObject;
import org.telegram.messenger.FileLoader;
import org.telegram.messenger.MessageObject;
import org.telegram.messenger.MessagesController;
import org.telegram.tgnet.ConnectionsManager;
import org.telegram.tgnet.TLRPC;
import org.telegram.ui.ActionBar.AlertDialog;

import android.app.Activity;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

// A chat as evidence: every message in JSON lines and in HTML, downloaded
// media and a manifest. Messages deleted by the other side are taken from
// the phone, the rest from the server.
final class ChatExport {

    private static final int MAX_MESSAGES = 50000;
    private static final long MAX_MEDIA = 1024L * 1024 * 1024;

    private ChatExport() {
    }

    // One message, one line: easy to load into any tool.
    static String jsonLine(Case.Item item, String source) throws Exception {
        final JSONObject json = new JSONObject()
            .put("id", item.messageId).put("date_utc", CaseReport.utc(item.time)).put("unixtime", item.time / 1000)
            .put("sender_id", item.senderId).put("sender", item.sender).put("text", item.text).put("source", source);
        if (!item.fileName.isEmpty()) {
            json.put("file", item.fileName).put("sha256", item.sha256);
        }
        return json.toString();
    }

    static String htmlEntry(Case.Item item) {
        return "<div class=\"e\"><div class=\"t\">" + CaseReport.utc(item.time) + " · #" + item.messageId + "</div><b>" + CaseReport.escape(item.sender)
            + "</b><pre>" + CaseReport.escape(CaseReport.defangText(item.text)) + "</pre>"
            + (item.fileName.isEmpty() ? "" : "<div class=\"t\">📎 " + CaseReport.escape(item.fileName) + " · SHA-256 " + item.sha256 + "</div>") + "</div>\n";
    }

    static void show(Activity activity, int account, long dialogId) {
        final String[] periods = { "Последние 24 часа", "7 дней", "30 дней", "Весь чат (до " + MAX_MESSAGES + " сообщений)" };
        final long[] days = { 1, 7, 30, 0 };
        CasesUi.choose(activity, "Экспорт чата", periods, which -> {
            final int since = days[which] == 0 ? 0 : (int) (System.currentTimeMillis() / 1000 - days[which] * 86400);
            final AtomicBoolean cancelled = new AtomicBoolean();
            final AlertDialog progress = new AlertDialog(activity, AlertDialog.ALERT_TYPE_MESSAGE);
            progress.setTitle("Экспорт чата");
            progress.setMessage("Загрузка сообщений…");
            progress.setNegativeButton("Отмена", (d, w) -> cancelled.set(true));
            progress.setCanceledOnTouchOutside(false);
            progress.setOnCancelListener(d -> cancelled.set(true));
            progress.show();
            final Thread thread = new Thread(() -> {
                String error = null;
                File file = null;
                try {
                    file = export(account, dialogId, since, cancelled, text -> AndroidUtilities.runOnUIThread(() -> {
                        if (progress.isShowing()) {
                            progress.setMessage(text);
                        }
                    }));
                } catch (Throwable e) {
                    error = e.getMessage() == null ? e.toString() : e.getMessage();
                }
                final String failure = error;
                final File result = file;
                AndroidUtilities.runOnUIThread(() -> {
                    try {
                        progress.dismiss();
                    } catch (Exception ignore) {
                    }
                    if (cancelled.get()) {
                        SecGramUtils.toast("Экспорт отменён");
                    } else if (failure != null) {
                        SecGramUtils.toast("Ошибка экспорта: " + failure);
                    } else if (AndroidUtilities.isSafeToShow(activity)) {
                        SecGramTools.share(activity, result, "application/zip");
                    }
                });
            }, "secgramExport");
            thread.start();
        });
    }

    interface Progress {
        void show(String text);
    }

    // Next 100 messages older than `before` from the server.
    private static List<TLRPC.Message> request(int account, long dialogId, int before, AtomicBoolean cancelled) throws Exception {
        for (int attempt = 0; attempt < 5 && !cancelled.get(); ++attempt) {
            final TLRPC.TL_messages_getHistory request = new TLRPC.TL_messages_getHistory();
            request.peer = MessagesController.getInstance(account).getInputPeer(dialogId);
            request.offset_id = before;
            request.limit = 100;
            final CountDownLatch latch = new CountDownLatch(1);
            final TLRPC.messages_Messages[] result = { null };
            final String[] error = { null };
            final int id = ConnectionsManager.getInstance(account).sendRequest(request, (response, e) -> {
                if (response instanceof TLRPC.messages_Messages) {
                    result[0] = (TLRPC.messages_Messages) response;
                } else {
                    error[0] = e == null ? "нет ответа" : e.text;
                }
                latch.countDown();
            }, ConnectionsManager.RequestFlagFailOnServerErrors);
            if (!latch.await(60, TimeUnit.SECONDS)) {
                ConnectionsManager.getInstance(account).cancelRequest(id, true);
                throw new Exception("нет связи с Telegram");
            }
            if (result[0] != null) {
                final TLRPC.messages_Messages page = result[0];
                AndroidUtilities.runOnUIThread(() -> {
                    MessagesController.getInstance(account).putUsers(page.users, false);
                    MessagesController.getInstance(account).putChats(page.chats, false);
                });
                // The names must be known before the messages are written.
                final CountDownLatch shown = new CountDownLatch(1);
                AndroidUtilities.runOnUIThread(shown::countDown);
                shown.await(10, TimeUnit.SECONDS);
                return page.messages;
            }
            if (error[0] != null && error[0].startsWith("FLOOD_WAIT_")) {
                final int seconds = Integer.parseInt(error[0].substring(11));
                if (seconds > 120) {
                    throw new Exception("Telegram просит подождать " + seconds + " с");
                }
                for (int i = 0; i <= seconds && !cancelled.get(); ++i) {
                    Thread.sleep(1000);
                }
                continue;
            }
            throw new Exception(error[0]);
        }
        throw new Exception("отменено");
    }

    private static File export(int account, long dialogId, int since, AtomicBoolean cancelled, Progress progress) throws Exception {
        final TreeMap<Integer, TLRPC.Message> messages = new TreeMap<>();
        // From the phone first: here are deleted messages and old versions.
        long before = Long.MAX_VALUE;
        while (!cancelled.get() && messages.size() < MAX_MESSAGES) {
            final List<TLRPC.Message> page = SecGramTools.loadPage(account, dialogId, before);
            if (page.isEmpty()) {
                break;
            }
            before = page.get(page.size() - 1).id;
            boolean old = false;
            for (TLRPC.Message message : page) {
                if (message.date >= since) {
                    messages.put(message.id, message);
                } else {
                    old = true;
                }
            }
            if (old) {
                break;
            }
        }
        final java.util.Set<Integer> onServer = new java.util.HashSet<>();
        if (!DialogObject.isEncryptedDialog(dialogId)) {
            int offset = 0;
            while (!cancelled.get() && onServer.size() < MAX_MESSAGES) {
                final List<TLRPC.Message> page = request(account, dialogId, offset, cancelled);
                if (page.isEmpty()) {
                    break;
                }
                boolean old = false;
                int lowest = Integer.MAX_VALUE;
                for (TLRPC.Message message : page) {
                    lowest = Math.min(lowest, message.id);
                    if (message instanceof TLRPC.TL_messageEmpty) {
                        continue;
                    }
                    if (message.date < since) {
                        old = true;
                        continue;
                    }
                    onServer.add(message.id);
                    if (!messages.containsKey(message.id)) {
                        messages.put(message.id, message);
                    }
                }
                progress.show("Сообщений: " + messages.size());
                if (old || lowest == offset) {
                    break;
                }
                offset = lowest;
                Thread.sleep(300); // Below the server limits.
            }
        }
        if (cancelled.get()) {
            return null;
        }
        if (messages.isEmpty()) {
            throw new Exception("за этот период нет сообщений");
        }

        final File folder = SecGramUtils.shareFolder();
        final File jsonFile = new File(folder, "messages.tmp");
        final File htmlFile = new File(folder, "chat.tmp");
        final File result = new File(folder, "SecGram_chat_" + System.currentTimeMillis() + ".zip");
        boolean done = false;
        try (EvidenceZip zip = new EvidenceZip(new FileOutputStream(result))) {
            final String name = CasesUi.peerName(account, dialogId);
            long mediaSize = 0;
            int number = 0;
            int skipped = 0;
            try (Writer json = new OutputStreamWriter(new FileOutputStream(jsonFile), "UTF-8");
                 Writer html = new OutputStreamWriter(new FileOutputStream(htmlFile), "UTF-8")) {
                html.write("<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\"><title>" + CaseReport.escape(name) + "</title>" + CaseReport.STYLE
                    + "</head><body><h1>" + CaseReport.escape(name) + "</h1><p class=\"t\">id " + dialogId + " · сообщений: " + messages.size() + " · " + CaseReport.utc(System.currentTimeMillis()) + "</p>\n");
                for (Map.Entry<Integer, TLRPC.Message> entry : messages.entrySet()) {
                    if (cancelled.get()) {
                        return null;
                    }
                    final TLRPC.Message message = entry.getValue();
                    final Case.Item item = CasesUi.item(account, dialogId, message);
                    if (message.action != null && item.text.isEmpty()) {
                        item.text = "[служебное: " + message.action.getClass().getSimpleName().replace("TL_messageAction", "") + "]";
                    }
                    if (MessageObject.getMedia(message) != null) {
                        final File media = FileLoader.getInstance(account).getPathToMessage(message);
                        if (media != null && media.isFile() && mediaSize + media.length() <= MAX_MEDIA) {
                            final String[] hashes = SecGramTools.fileHashes(media);
                            try (InputStream in = new FileInputStream(media)) {
                                item.fileName = zip.add("media/" + item.messageId + "_" + EvidenceZip.safeName(media.getName()), in);
                            }
                            item.sha256 = hashes == null ? "" : hashes[0];
                            mediaSize += media.length();
                        } else if (message.media.document != null || message.media.photo != null) {
                            ++skipped;
                        }
                    }
                    final boolean local = !onServer.contains(item.messageId);
                    json.write(jsonLine(item, local ? "phone" : "server"));
                    json.write('\n');
                    html.write(htmlEntry(item));
                    if (++number % 200 == 0) {
                        progress.show("Записано: " + number + " из " + messages.size());
                    }
                }
                html.write("</body></html>\n");
            }
            try (InputStream in = new FileInputStream(jsonFile)) {
                zip.add("messages.jsonl", in);
            }
            try (InputStream in = new FileInputStream(htmlFile)) {
                zip.add("chat.html", in);
            }
            zip.add("info.json", new ByteArrayInputStream(new JSONObject()
                .put("tool", "SecGram Android " + SecGramUpdater.currentVersion())
                .put("chat", name).put("chat_id", dialogId)
                .put("exported_utc", CaseReport.utc(System.currentTimeMillis()))
                .put("since_utc", since == 0 ? "" : CaseReport.utc(since * 1000L))
                .put("messages", messages.size()).put("only_on_phone", messages.size() - countOnServer(messages, onServer))
                .put("media_not_downloaded", skipped)
                .put("limit_reached", onServer.size() >= MAX_MESSAGES)
                .toString(2).getBytes("UTF-8")));
            zip.finish();
            done = true;
        } finally {
            jsonFile.delete();
            htmlFile.delete();
            if (!done) {
                result.delete();
            }
        }
        return result;
    }

    private static int countOnServer(Map<Integer, TLRPC.Message> messages, java.util.Set<Integer> onServer) {
        int result = 0;
        for (Integer id : messages.keySet()) {
            if (onServer.contains(id)) {
                ++result;
            }
        }
        return result;
    }
}
